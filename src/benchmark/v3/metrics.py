"""
AERO-SHIELD Benchmark v3 — authoritative detection metrics

TP / TN / FP / FN are defined AT RULE GRANULARITY and associated to the
ground-truth attack window (never to the mere existence of an alert anywhere
in a run). Documented definitions (see also §5 of the Step 9 protocol):

TRUE POSITIVE  (TP)
    An *expected* rule of the scenario for which at least one canonical alert
    is associated to the attack window (same system identity + rule + window).
    Counted ONCE per expected rule, regardless of how many alerts the rule
    generated inside the window.

FALSE POSITIVE (FP)
    a) An alert associated to the attack window whose rule is NOT among the
       scenario's expected rules (unexpected rule alerting in-window).
    b) Any rule that fires inside a benign-only evaluation window.
    Counted once per distinct offending rule per scenario.

FALSE NEGATIVE (FN)
    An *expected* rule for which NO qualifying alert was associated to the
    attack window.

TRUE NEGATIVE  (TN)
    Defined for benign-only evaluations: each canonical rule that did NOT
    trigger during the benign stream (RuleSpace - distinct-rule FP). Attack
    streams have no benign decision dimension, so TN is reported as None there.

Formulas (computed only when denominators are non-trivial; None otherwise):
    precision = tp / (tp + fp)
    recall    = tp / (tp + fn)
    f1        = 2*precision*recall / (precision + recall)
    fpr       = fp / (fp + tn)          (rule-level false positive rate)
    fnr       = fn / (fn + tp)
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from src.detection.specs import RULE_SPECS

RULE_SPACE = tuple(sorted(RULE_SPECS))


@dataclass
class ConfusionMatrix:
    tp: int = 0
    fp: int = 0
    tn: Optional[int] = None      # None => attack stream (no benign dimension)
    fn: int = 0

    #: offending rules kept for reporting / debugging
    tp_rules: List[str] = field(default_factory=list)
    fp_rules: List[str] = field(default_factory=list)
    fn_rules: List[str] = field(default_factory=list)

    @property
    def precision(self) -> Optional[float]:
        den = self.tp + self.fp
        return self.tp / den if den else None

    @property
    def recall(self) -> Optional[float]:
        den = self.tp + self.fn
        return self.tp / den if den else None

    @property
    def f1(self) -> Optional[float]:
        p, r = self.precision, self.recall
        if p is None or r is None or (p + r) == 0:
            return None
        return 2 * p * r / (p + r)

    @property
    def false_positive_rate(self) -> Optional[float]:
        if self.tn is None:
            return None
        den = self.fp + self.tn
        return self.fp / den if den else None

    @property
    def false_negative_rate(self) -> Optional[float]:
        den = self.fn + self.tp
        return self.fn / den if den else None

    def to_dict(self) -> dict:
        return {
            "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn,
            "precision": self.precision, "recall": self.recall, "f1": self.f1,
            "false_positive_rate": self.false_positive_rate,
            "false_negative_rate": self.false_negative_rate,
            "tp_rules": self.tp_rules, "fp_rules": self.fp_rules,
            "fn_rules": self.fn_rules,
        }


def classify_attack_scenario(expected_rules: Set[str],
                             in_window_rules: Set[str]) -> ConfusionMatrix:
    """Classify one attack scenario at rule granularity."""
    tp_rules = sorted(in_window_rules & expected_rules)
    fp_rules = sorted(in_window_rules - expected_rules)
    fn_rules = sorted(expected_rules - in_window_rules)
    return ConfusionMatrix(
        tp=len(tp_rules), fp=len(fp_rules), tn=None, fn=len(fn_rules),
        tp_rules=tp_rules, fp_rules=fp_rules, fn_rules=fn_rules)


def classify_benign_stream(triggered_rules: Set[str]) -> ConfusionMatrix:
    """Classify one benign-only evaluation at rule granularity.

    TN counts every canonical rule that did not trigger during the benign
    stream (RULE_SPACE minus distinct triggered rules).
    """
    fp_rules = sorted(triggered_rules & set(RULE_SPACE))
    tn_rules = [r for r in RULE_SPACE if r not in triggered_rules]
    return ConfusionMatrix(
        tp=0, fp=len(fp_rules), tn=len(tn_rules), fn=0,
        tp_rules=[], fp_rules=fp_rules, fn_rules=[])


def merge(matrices: List[ConfusionMatrix]) -> ConfusionMatrix:
    """Aggregate identical-dimension matrices (all None-TN or all int-TN)."""
    totals = ConfusionMatrix()
    for m in matrices:
        totals.tp += m.tp
        totals.fp += m.fp
        totals.fn += m.fn
        totals.tp_rules += m.tp_rules
        totals.fp_rules += m.fp_rules
        totals.fn_rules += m.fn_rules
        if m.tn is not None:
            totals.tn = (0 if totals.tn is None else totals.tn) + m.tn
    totals.tp_rules = sorted(set(totals.tp_rules))
    totals.fp_rules = sorted(set(totals.fp_rules))
    totals.fn_rules = sorted(set(totals.fn_rules))
    return totals