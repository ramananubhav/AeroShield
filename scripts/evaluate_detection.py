#!/usr/bin/env python3
"""Run AeroShield's reproducible detection accuracy evaluation.

Modes:
  - Controlled synthetic multi-variant corpus (always runs, offline)
  - Optional live DVD benign baseline capture (``--live-seconds 30``) against
    a running AeroShield instance on ``http://127.0.0.1:5001``
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.evaluation.evaluator import (
    REPORT_JSON_PATH,
    REPORT_MD_PATH,
    run_controlled_evaluation,
    save_evaluation_report,
)


def _get_json(base_url: str, path: str) -> dict:
    with urllib.request.urlopen(f"{base_url.rstrip('/')}{path}", timeout=10) as r:
        return json.loads(r.read().decode())


def measure_live_benign(base_url: str, duration_s: float) -> dict:
    t0_status = _get_json(base_url, "/api/ids/status")
    t0_alerts = _get_json(base_url, "/api/ids/alerts?limit=1000")["alerts"]
    seen_ids = {a["alert_id"] for a in t0_alerts}
    ev0 = int(t0_status.get("message_count") or 0)
    cap_mode = (t0_status.get("capture") or {}).get("mode", "unknown")

    print(f"Measuring live benign DVD wire baseline for {duration_s:.0f}s on {base_url} (mode={cap_mode})...")
    time.sleep(duration_s)

    t1_status = _get_json(base_url, "/api/ids/status")
    t1_alerts = _get_json(base_url, "/api/ids/alerts?limit=1000")["alerts"]
    new_alerts = [a for a in t1_alerts if a["alert_id"] not in seen_ids]
    ev1 = int(t1_status.get("message_count") or 0)
    events_obs = max(0, ev1 - ev0)
    by_rule = dict(Counter(a["rule_id"] for a in new_alerts))
    fp_per_min = round(len(new_alerts) / max(duration_s / 60.0, 1e-6), 2)
    fp_per_1k = round((len(new_alerts) / events_obs) * 1000.0, 2) if events_obs > 0 else 0.0

    return {
        "measured": True,
        "duration_s": round(duration_s, 1),
        "capture_mode": cap_mode,
        "events_observed": events_obs,
        "total_alerts": len(new_alerts),
        "alerts_by_rule": by_rule,
        "fp_per_min": fp_per_min,
        "fp_per_1000_events": fp_per_1k,
        "note": "Live idle/benign DVD capture with no attack injections during the window.",
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="AeroShield Detection Evaluation")
    ap.add_argument("--live-seconds", type=float, default=0.0, help="Capture live benign baseline for N seconds")
    ap.add_argument("--api-url", type=str, default="http://127.0.0.1:5001")
    args = ap.parse_args()

    live = None
    if args.live_seconds > 0:
        live = measure_live_benign(args.api_url, args.live_seconds)

    report = run_controlled_evaluation(live_benign_stats=live)
    save_evaluation_report(report)
    cs = report["controlled_synthetic"]
    print(f"\n=== Controlled Synthetic Multi-Variant Corpus ===")
    print(f"TP={cs['tp']} FP={cs['fp']} FN={cs['fn']} TN={cs['tn']}")
    print(f"Precision={cs['precision']:.4f} Recall={cs['recall']:.4f} F1={cs['f1_score']:.4f} FPR={cs['fpr']:.4f}")
    if live:
        print(f"\n=== Live DVD Benign Baseline ({live['duration_s']}s) ===")
        print(f"Events={live['events_observed']} Alerts={live['total_alerts']} FP/min={live['fp_per_min']} FP/1k={live['fp_per_1000_events']} ByRule={live['alerts_by_rule']}")
    print(f"\nSaved:\n  {REPORT_JSON_PATH}\n  {REPORT_MD_PATH}")


if __name__ == "__main__":
    main()
