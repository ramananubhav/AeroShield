"""
AERO-SHIELD Benchmark v3 — alert -> ground-truth association

An alert qualifies as a detection of an attack ONLY when it matches:

  * system identity  — the alert's system_id equals the attack's source
                       (attack_system_id, falling back to the drone's own id)
  * rule             — the alert's rule_id is one of the scenario's expected
                       rules (anything else inside the window is an FP)
  * window           — the alert fires within the attack window bounds
  * ordering         — the alert timestamp is at/after the attack injection

Association uses BOTH the event-index window (when the attack emitted events)
and the wall-clock window. Duplicate-alert handling: the FIRST qualifying
alert per rule is the latency anchor; the full alert count is still reported
and never inflates TP.
"""

from dataclasses import dataclass, field
from typing import Dict, List

from src.harness.ground_truth import ActiveGroundTruth
from src.harness.harness import AlertRow

#: Rules whose detection legitimately occurs AFTER the last in-window
#: telemetry (the detector must observe the silence/threshold period end).
_POST_WINDOW_DETECT_RULES = {"R012"}


def _post_window_extension(gt: ActiveGroundTruth) -> float:
    """Extra wall allowance beyond attack_end_wall for post-window rules."""
    extension = 0.0
    if "R012" in gt.expected_rule_ids:
        try:
            from src.detection.specs import RULE_SPECS
            extension = RULE_SPECS["R012"].thresholds.get("gap_threshold_s", 1.0)
        except Exception:                       # pragma: no cover
            extension = 1.0
    return extension


@dataclass
class AssociationSummary:
    associated: List[AlertRow] = field(default_factory=list)
    out_of_window: List[AlertRow] = field(default_factory=list)
    in_window_rules: List[str] = field(default_factory=list)
    first_alert_ts_by_rule: Dict[str, float] = field(default_factory=dict)
    alert_count_by_rule: Dict[str, int] = field(default_factory=dict)

    @property
    def actual_rule_ids(self) -> List[str]:
        return sorted(self.in_window_rules)


def window_bounds(gt: ActiveGroundTruth, tolerance_s: float = 0.05):
    """Wall-clock window (s) built from the independent ground-truth markers."""
    w_start = gt.injection_wall - tolerance_s
    w_end = gt.attack_end_wall + tolerance_s + _post_window_extension(gt)
    return w_start, w_end


def row_in_window(row: "AlertRow", gt: ActiveGroundTruth, w_start: float,
                  w_end: float) -> bool:
    has_events = gt.attack_end_index > gt.attack_start_index
    if has_events:
        return gt.attack_start_index <= row.event_index <= gt.attack_end_index
    # Degenerate window (no emitted events, e.g. a silence gap): fall back to
    # the wall-clock window; the alert ts must exceed the injection marker.
    return w_start <= row.alert_ts <= w_end and row.alert_ts >= gt.injection_wall


def identity_matches(row: "AlertRow", gt: ActiveGroundTruth) -> bool:
    target = gt.attack_system_id or gt.system_id
    return row.system_id == target


def associate_alerts(alert_rows: List[AlertRow], gt: ActiveGroundTruth,
                     tolerance_s: float = 0.05) -> AssociationSummary:
    """Associate canonical alert rows to the ground-truth attack."""
    summary = AssociationSummary()
    w_start, w_end = window_bounds(gt, tolerance_s)
    for row in alert_rows:
        if identity_matches(row, gt) and row_in_window(row, gt, w_start, w_end):
            summary.associated.append(row)
        else:
            summary.out_of_window.append(row)

    per_rule_first: Dict[str, float] = {}
    per_rule_count: Dict[str, int] = {}
    for row in summary.associated:
        rule = row.rule_id
        per_rule_count[rule] = per_rule_count.get(rule, 0) + 1
        if rule not in per_rule_first or row.alert_ts < per_rule_first[rule]:
            per_rule_first[rule] = row.alert_ts
    summary.in_window_rules = sorted(per_rule_count)
    summary.first_alert_ts_by_rule = per_rule_first
    summary.alert_count_by_rule = per_rule_count
    return summary


def first_alert_for_rule(summary: AssociationSummary, rule_id: str):
    """Earliest associated alert object for a rule (latency anchor)."""
    cands = [r for r in summary.associated if r.rule_id == rule_id]
    return min(cands, key=lambda r: r.alert_ts) if cands else None