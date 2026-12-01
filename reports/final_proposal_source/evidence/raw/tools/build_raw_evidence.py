"""
Build the machine-readable raw evidence tables for the Objective 2 package.

READ-ONLY with respect to the project: reads the canonical benchmark
(runs/benchmark/v3/BENCH-V3-FULL.jsonl, SHA verified before and after) and the
live IDS forensic logs (runs/run_*/events.jsonl, alerts.jsonl). Writes only to
reports/raw/.

Usage (from aero-shield/):
    .venv/bin/python reports/raw/tools/build_raw_evidence.py
"""
import csv
import datetime as dt
import hashlib
import json
import math
import os
import statistics
import sys
from collections import Counter, defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
OUT = os.path.join(ROOT, "reports", "raw")
BENCH = os.path.join(ROOT, "runs", "benchmark", "v3", "BENCH-V3-FULL.jsonl")
CANONICAL_SHA = "009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247"
IST = dt.timezone(dt.timedelta(hours=5, minutes=30))

# Live runs recorded on this machine after the migration (2026-09-25 IST).
MIGRATION_START = 1790352000          # 2026-09-25 21:10 IST
FIXED_STACK_START = 1790358806        # first IDS run with repaired router/listener
VEHICLE_SYSID = 1
MAX_SEGMENT_SPEED = 50.0              # m/s; faster "segments" are discontinuities
DO_SET_MODE = 176
#: Accepted GCS commands that change the flight mode (MAV_CMD ids):
#: DO_SET_MODE, NAV_LOITER_UNLIM, NAV_RETURN_TO_LAUNCH, NAV_LAND, NAV_TAKEOFF,
#: MISSION_START, DO_REPOSITION.
MODE_COMMANDS = {176, 17, 20, 21, 22, 300, 192}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def ist(ts):
    return dt.datetime.fromtimestamp(ts, IST).strftime("%Y-%m-%d %H:%M:%S IST") if ts else ""


def hav(a, b):
    r = 6371000.0
    p1, p2 = math.radians(a[0]), math.radians(b[0])
    dp, dl = p2 - p1, math.radians(b[1] - a[1])
    x = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(x))


def write_csv(name, rows, fields):
    path = os.path.join(OUT, name)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)
    print("wrote", os.path.relpath(path, ROOT), len(rows), "rows")


def r3(x):
    return None if x is None else round(float(x), 3)


# ---------------------------------------------------------------------------
# Benchmark V3 (read-only)
# ---------------------------------------------------------------------------

def benchmark():
    sha_before = sha256(BENCH)
    if sha_before != CANONICAL_SHA:
        sys.exit("canonical benchmark SHA mismatch: %s" % sha_before)
    recs = [json.loads(l) for l in open(BENCH) if l.strip()]
    rows, seen = [], Counter()
    per_rule = defaultdict(lambda: {"expected": 0, "tp": 0, "fp": 0, "fn": 0, "lat": []})
    totals = Counter()
    for r in recs:
        if r["record_type"] == "protocol":
            continue
        key = (r["scenario_id"], r.get("source_type"))
        seen[key] += 1
        for k in ("tp", "fp", "fn", "tn"):
            totals[k] += r.get(k) or 0
        if r["record_type"] == "detection":
            for rule, pr in (r.get("per_rule") or {}).items():
                s = per_rule[rule]
                s["expected"] += 1 if pr.get("expected") else 0
                for k in ("tp", "fp", "fn"):
                    s[k] += pr.get(k) or 0
                if pr.get("injection_to_alert_ms") is not None:
                    s["lat"].append(pr["injection_to_alert_ms"])
        rows.append({
            "scenario_id": r["scenario_id"], "run_occurrence": seen[key],
            "record_type": r["record_type"], "benchmark_class": r.get("benchmark_class"),
            "source_type": r.get("source_type"), "timing_mode": r.get("timing_mode"),
            "attack_category": r.get("attack_category"),
            "expected_rules": " ".join(r.get("expected_rule_ids") or []),
            "actual_rules": " ".join(r.get("actual_rule_ids") or []),
            "tp": r.get("tp"), "fp": r.get("fp"), "fn": r.get("fn"), "tn": r.get("tn"),
            "passed": r.get("passed"), "events_processed": r.get("events_processed"),
            "events_dropped": r.get("events_dropped"), "stream_duration_s": r3(r.get("stream_duration_s")),
            "distance_m": r3(r.get("distance_m")), "official_detection_latency_ms": r3(r.get("official_detection_latency_ms")),
            "injection_to_receive_ms": r3(r.get("injection_to_receive_ms")),
            "receive_to_detection_ms": r3(r.get("receive_to_detection_ms")),
            "receive_to_alert_ms": r3(r.get("receive_to_alert_ms")),
            "attack_to_threshold_ms": r3(r.get("attack_to_threshold_ms")),
            "engine_processing_latency_ms": r3(r.get("engine_processing_latency_ms")),
            "processing_avg_ms": r3(r.get("processing_avg_ms")), "processing_p95_ms": r3(r.get("processing_p95_ms")),
            "processing_p99_ms": r3(r.get("processing_p99_ms")), "processing_max_ms": r3(r.get("processing_max_ms")),
            "cpu_seconds": r3(r.get("cpu_seconds")), "events_per_sec": r3(r.get("events_per_sec")),
            "bytes_processed_peak": r.get("bytes_processed_peak"),
        })
    fields = list(rows[0].keys())
    write_csv("BENCHMARK_SUMMARY.csv", rows, fields)
    rule_rows = []
    for rule in sorted(per_rule):
        s = per_rule[rule]
        lat = s["lat"]
        rule_rows.append({"rule_id": rule, "expected_occurrences": s["expected"], "tp": s["tp"], "fp": s["fp"], "fn": s["fn"],
                          "recall": r3(s["tp"] / (s["tp"] + s["fn"])) if s["tp"] + s["fn"] else None,
                          "latency_ms_min": r3(min(lat)) if lat else None,
                          "latency_ms_median": r3(statistics.median(lat)) if lat else None,
                          "latency_ms_max": r3(max(lat)) if lat else None})
    write_csv("BENCHMARK_PER_RULE.csv", rule_rows, list(rule_rows[0].keys()))
    det = [r for r in recs if r["record_type"] == "detection"]
    tp, fp, fn, tn = (totals[k] for k in ("tp", "fp", "fn", "tn"))
    agg = {
        "sha256": sha_before, "records_total": len(recs),
        "records_by_type": dict(Counter(r["record_type"] for r in recs)),
        "unique_attack_scenarios": sorted({(r["scenario_id"], r.get("source_type")) for r in det}),
        "unique_attack_scenario_count": len({(r["scenario_id"], r.get("source_type")) for r in det}),
        "rerun_detection_records": sum(1 for r in rows if r["record_type"] == "detection" and r["run_occurrence"] > 1),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "recall": tp / (tp + fn) if tp + fn else None,
        "precision": tp / (tp + fp) if tp + fp else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "accuracy": (tp + tn) / (tp + tn + fp + fn) if tp + tn + fp + fn else None,
        "benign_records": [{k: r.get(k) for k in ("scenario_id", "events_processed", "stream_duration_s", "tn", "fp", "distance_m")}
                           for r in recs if r["record_type"] == "benign"],
        "protocol": [{k: v for k, v in r.items()} for r in recs if r["record_type"] == "protocol"],
        "official_latency_ms_detection": sorted(r3(r["official_detection_latency_ms"]) for r in det
                                                if r.get("official_detection_latency_ms") is not None),
    }
    return agg, rows


# ---------------------------------------------------------------------------
# Live runs (IDS forensic logs)
# ---------------------------------------------------------------------------

def classify_alert(run_id, alert, ctx):
    rule = alert["rule_id"]
    t = alert["timestamp"]
    if rule == "R006":
        if ctx["foreign_heartbeat_near"](t):
            return "artifact", "foreign MAVLink node heartbeat (sysid != 1) read as vehicle mode"
        if ctx["set_mode_ack_near"](t):
            return "operator", "accepted GCS mode command (DO_SET_MODE/LOITER/RTL/...) -> mode change -> R006 per current semantics"
        return "unclassified", "mode change without an accepted mode command in the +/-3 s log window"
    if rule == "R014":
        return "controlled-attack", "controlled PARAM_SET FENCE_ENABLE 0->1 through the router (SITL)"
    if rule == "R004":
        if t < FIXED_STACK_START:
            return "artifact", "pre-fix router mirrored GCS uplink (sysid 255) to the IDS"
        return "artifact", "foreign MAVLink node (MAVProxy check, sysid 255) on SITL serial1, routed to serial0"
    if rule == "R010":
        return "artifact", "WSL host clock step (~1.3 s every ~32 s) before the monotonic receive clock fix"
    if rule == "R003":
        return "genuine-anomaly", "vehicle disarmed in flight -> real free fall > 10 m/s"
    if rule == "R009":
        return "suspected-false-positive", "normal AUTO deceleration: GPS speed ~5 m/s with pitch ~0 deg"
    return "unclassified", ""


#: A run is treated as still being written if its event log changed within
#: this many seconds. Such runs are excluded (no partially written logs).
ACTIVE_WINDOW_S = 120.0


def run_is_finalized(run_dir):
    """(finalized, reason). metadata.json = clean IDS shutdown; otherwise the
    log must have been idle for ACTIVE_WINDOW_S (writer gone)."""
    if os.path.exists(os.path.join(run_dir, "metadata.json")):
        return True, "clean shutdown (metadata.json)"
    idle = dt.datetime.now().timestamp() - os.path.getmtime(os.path.join(run_dir, "events.jsonl"))
    if idle > ACTIVE_WINDOW_S:
        return True, "writer stopped (log idle %.0f s; no metadata.json)" % idle
    return False, "ACTIVE: log written %.0f s ago" % idle


def final_status(run):
    """Listener counters captured just before a clean stop, if recorded."""
    p = os.path.join(OUT, "live_evidence", "ids_final_status_%s.json" % run)
    return json.load(open(p)) if os.path.exists(p) else None


FREEZE = {"finalized_runs": [], "excluded_runs": []}


def live_runs():
    base = os.path.join(ROOT, "runs")
    runs = sorted(d for d in os.listdir(base) if d.startswith("run_"))
    run_rows, alert_rows, dist_rows = [], [], []
    for run in runs:
        start = int(run.split("_")[1])
        path = os.path.join(base, run, "events.jsonl")
        if start < MIGRATION_START or not os.path.exists(path) or os.path.getsize(path) < 5000:
            continue
        finalized, reason = run_is_finalized(os.path.join(base, run))
        if not finalized:
            FREEZE["excluded_runs"].append({"run_id": run, "reason": reason})
            continue
        FREEZE["finalized_runs"].append({"run_id": run, "finalization": reason})
        events = []
        with open(path) as f:
            for line in f:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        if not events:
            continue
        types = Counter(e.get("event_type") for e in events)
        modes, armed = [], None
        dist_all = dist_armed = 0.0
        discontinuities = 0
        prev, prev_t = None, None
        max_rel_alt, max_gs = None, None
        set_mode_acks, foreign_hb = [], []
        for e in events:
            et = e.get("event_type")
            if et == "HEARTBEAT":
                if e.get("system_id") == VEHICLE_SYSID:
                    if not modes or modes[-1] != e.get("flight_mode"):
                        modes.append(e.get("flight_mode"))
                    armed = e.get("armed")
                else:
                    foreign_hb.append(e["timestamp"])
            elif et == "COMMAND_ACK":
                c = e.get("command") or {}
                if c.get("command") in MODE_COMMANDS and c.get("result") == 0:
                    set_mode_acks.append(e["timestamp"])
            elif et == "VFR_HUD":
                gs = (e.get("raw_payload") or {}).get("groundspeed")
                if gs is not None:
                    max_gs = gs if max_gs is None else max(max_gs, gs)
            elif et == "GPS_POSITION" and e.get("system_id") == VEHICLE_SYSID and e.get("position"):
                p = (e["position"]["lat"], e["position"]["lon"])
                rel = (e.get("raw_payload") or {}).get("relative_alt")
                if rel is not None:
                    max_rel_alt = rel if max_rel_alt is None else max(max_rel_alt, rel)
                if prev is not None:
                    d = hav(prev, p)
                    dtt = max(e["timestamp"] - prev_t, 1e-3)
                    if d / dtt > MAX_SEGMENT_SPEED and d > 20:
                        discontinuities += 1
                    else:
                        dist_all += d
                        if armed:
                            dist_armed += d
                prev, prev_t = p, e["timestamp"]
        t0, t1 = events[0]["timestamp"], events[-1]["timestamp"]
        alerts = []
        ap = os.path.join(base, run, "alerts.jsonl")
        if os.path.exists(ap):
            alerts = [json.loads(l) for l in open(ap) if l.strip()]
        ctx = {
            "set_mode_ack_near": lambda t: any(-3.0 <= t - a <= 3.0 for a in set_mode_acks),
            "foreign_heartbeat_near": lambda t: any(-3.0 <= t - h <= 3.0 for h in foreign_hb),
        }
        cls_counts = Counter()
        for a in alerts:
            cls, note = classify_alert(run, a, ctx)
            cls_counts[cls] += 1
            alert_rows.append({"run_id": run, "alert_id": a["alert_id"], "time_ist": ist(a["timestamp"]),
                               "rule_id": a["rule_id"], "severity": a["severity"], "confidence": a["confidence"],
                               "flight_phase": a.get("flight_phase"), "description": a["description"],
                               "classification": cls, "note": note})
        stack = "fixed" if start >= FIXED_STACK_START else "pre-fix (stale router/listener)"
        hours = (t1 - t0) / 3600.0
        fs = final_status(run)
        dropped = (fs["listener_stats"]["events_dropped"] if fs else "not recorded in forensic log")
        row = {
            "run_id": run, "start_ist": ist(t0), "end_ist": ist(t1), "duration_s": round(t1 - t0),
            "stack_state": stack, "events": len(events), "gps_position_events": types.get("GPS_POSITION", 0),
            "param_value_events": types.get("PARAM_VALUE", 0), "vehicle_modes_seen": " > ".join(m or "?" for m in modes),
            "distance_m": round(dist_all), "distance_armed_m": round(dist_armed), "position_discontinuities": discontinuities,
            "max_rel_alt_m": r3(max_rel_alt), "max_groundspeed_mps": r3(max_gs),
            "events_dropped": dropped,
            "finalization": FREEZE["finalized_runs"][-1]["finalization"],
            "alerts_total": len(alerts), "alerts_by_rule": " ".join("%s:%d" % kv for kv in sorted(Counter(a["rule_id"] for a in alerts).items())),
            "alerts_by_class": " ".join("%s:%d" % kv for kv in sorted(cls_counts.items())),
            "suspected_fp": cls_counts.get("suspected-false-positive", 0),
        }
        run_rows.append(row)
        if dist_all > 0:
            dist_rows.append({"run_id": run, "stack_state": stack, "duration_s": row["duration_s"],
                              "distance_m": row["distance_m"], "distance_armed_m": row["distance_armed_m"],
                              "position_discontinuities_excluded": discontinuities, "events": len(events),
                              "events_dropped": dropped,
                              "alerts_total": len(alerts), "suspected_fp": row["suspected_fp"],
                              "alerts_per_km": r3(len(alerts) / (dist_all / 1000.0)) if dist_all >= 100 else None,
                              "suspected_fp_per_km": r3(row["suspected_fp"] / (dist_all / 1000.0)) if dist_all >= 100 else None,
                              "suspected_fp_per_hour": r3(row["suspected_fp"] / hours) if hours > 0 else None,
                              "definition": "distance flown by the monitored vehicle while the IDS was continuously "
                                            "operating (project definition; the official metric is not defined further)",
                              "source": "runs/%s/events.jsonl (GLOBAL_POSITION_INT, sysid 1, haversine)" % run})
    write_csv("LIVE_RUN_SUMMARY.csv", run_rows, list(run_rows[0].keys()))
    write_csv("LIVE_ALERTS.csv", alert_rows, list(alert_rows[0].keys()))
    write_csv("DISTANCE_SUMMARY.csv", dist_rows, list(dist_rows[0].keys()))
    return run_rows, alert_rows, dist_rows


# ---------------------------------------------------------------------------
# Latency table (benchmark + engine + live)
# ---------------------------------------------------------------------------

def latency(bench_rows):
    rows = []
    for r in bench_rows:
        if r["record_type"] != "detection":
            continue
        rows.append({"layer": "benchmark (event-time, virtual-paced clock)", "id": "%s#%d" % (r["scenario_id"], r["run_occurrence"]),
                     "source_type": r["source_type"], "rules": r["expected_rules"],
                     "official_detection_latency_ms": r["official_detection_latency_ms"],
                     "receive_to_alert_ms": r["receive_to_alert_ms"], "attack_to_threshold_ms": r["attack_to_threshold_ms"],
                     "engine_processing_latency_ms": r["engine_processing_latency_ms"],
                     "processing_p95_ms": r["processing_p95_ms"], "evidence": "runs/benchmark/v3/BENCH-V3-FULL.jsonl"})
    ev = os.path.join(OUT, "live_evidence", "r014_evidence_run_1790358806.json")
    if os.path.exists(ev):
        t = json.load(open(ev)).get("timing", {})
        rows.append({"layer": "live SITL wall clock", "id": "LIVE-R014 (run_1790358806)", "source_type": "sitl",
                     "rules": "R014",
                     "official_detection_latency_ms": t.get("attack_to_alert_created_ms"),
                     "receive_to_alert_ms": r3((t["alert_created_wall"] - t["param_value_ids_event_ts"]) * 1000.0)
                     if t.get("param_value_ids_event_ts") else None,
                     "attack_to_threshold_ms": None, "engine_processing_latency_ms": None, "processing_p95_ms": None,
                     "api_visible_ms": t.get("attack_to_api_visible_ms"),
                     "evidence": "reports/raw/live_evidence/r014_evidence_run_1790358806.json"})
    write_csv("LATENCY_SUMMARY.csv", rows, ["layer", "id", "source_type", "rules", "official_detection_latency_ms",
                                             "receive_to_alert_ms", "attack_to_threshold_ms", "engine_processing_latency_ms",
                                             "processing_p95_ms", "api_visible_ms", "evidence"])


# ---------------------------------------------------------------------------
# Resource table (benchmark synthetic + live measurements if present)
# ---------------------------------------------------------------------------

def resources(bench_rows):
    rows = []
    for r in bench_rows:
        if r["record_type"] == "sustained":
            rows.append({"layer": "benchmark sustained (in-memory, as-fast-as-possible)", "id": r["scenario_id"],
                         "events": r["events_processed"], "duration_s": r["stream_duration_s"],
                         "events_per_sec": r["events_per_sec"], "dropped": r["events_dropped"],
                         "cpu_seconds": r["cpu_seconds"], "cpu_percent_one_core": None, "rss_mb": None,
                         "processing_p95_ms": r["processing_p95_ms"], "processing_p99_ms": r["processing_p99_ms"],
                         "processing_max_ms": r["processing_max_ms"], "evidence": "runs/benchmark/v3/BENCH-V3-FULL.jsonl"})
    for name in sorted(os.listdir(OUT)):
        if name.startswith("resource_live_") and name.endswith(".json"):
            m = json.load(open(os.path.join(OUT, name)))
            for proc, s in m["processes"].items():
                rows.append({"layer": "live SITL measurement (%s, %.0f s)" % (m["host"], m["duration_s"]), "id": proc,
                             "events": m["ids_events_delta"] if proc == "ids" else None, "duration_s": m["duration_s"],
                             "events_per_sec": r3(m["ids_events_delta"] / m["duration_s"]) if proc == "ids" else None,
                             "dropped": m["ids_dropped_end"] if proc == "ids" else None,
                             "errors": m.get("ids_errors_end") if proc == "ids" else None,
                             "queue_max": m.get("ids_queue_size_max_sampled", m.get("ids_queue_size_end")) if proc == "ids" else None,
                             "cpu_seconds": s["cpu_seconds"],
                             "cpu_percent_one_core": s["cpu_percent_one_core_mean"],
                             "cpu_percent_one_core_max": s["cpu_percent_one_core_max"],
                             "rss_mb": s["rss_mb_max"], "processing_p50_ms": None, "processing_p95_ms": None,
                             "processing_p99_ms": None, "processing_max_ms": None, "evidence": "reports/raw/" + name})
        if name.startswith("stress_inmemory_") and name.endswith(".json"):
            m = json.load(open(os.path.join(OUT, name)))
            for r in m["results"]:
                rows.append({"layer": "in-memory paced stress (%s path, %s, %.0f s)" % (r["mode"], m["host"], r["feed_duration_s"]),
                             "id": "%s@%d eps" % (r["mode"], r["target_rate_eps"]),
                             "events": r["processed_events"], "duration_s": r["feed_duration_s"],
                             "events_per_sec": r["processed_eps_during_feed_mean"],
                             "offered_eps": r["offered_eps"], "dropped": r["listener_events_dropped"],
                             "errors": r["listener_errors"] + r["listener_callback_errors"],
                             "queue_max": r["backlog_max"], "cpu_seconds": r["consumer_thread_cpu_s"],
                             "cpu_percent_one_core": r["consumer_thread_cpu_pct_mean"], "cpu_percent_one_core_max": None,
                             "rss_mb": r["rss_mb_max"], "processing_p50_ms": r["processing_ms_p50"],
                             "processing_p95_ms": r["processing_ms_p95"], "processing_p99_ms": r["processing_ms_p99"],
                             "processing_max_ms": r["processing_ms_max"], "evidence": "reports/raw/" + name})
    write_csv("RESOURCE_SUMMARY.csv", rows, ["layer", "id", "events", "duration_s", "events_per_sec", "offered_eps", "dropped",
                                              "errors", "queue_max", "cpu_seconds", "cpu_percent_one_core",
                                              "cpu_percent_one_core_max", "rss_mb", "processing_p50_ms", "processing_p95_ms",
                                              "processing_p99_ms", "processing_max_ms", "evidence"])


def main():
    agg, bench_rows = benchmark()
    run_rows, alert_rows, dist_rows = live_runs()
    latency(bench_rows)
    resources(bench_rows)
    agg["sha256_after"] = sha256(BENCH)
    agg["generated_ist"] = ist(dt.datetime.now().timestamp())
    json.dump(agg, open(os.path.join(OUT, "benchmark_aggregates.json"), "w"), indent=2, default=str)
    freeze = dict(FREEZE, generated_ist=agg["generated_ist"], benchmark_sha256_before=agg["sha256"],
                  benchmark_sha256_after=agg["sha256_after"], benchmark_sha256_canonical=CANONICAL_SHA,
                  benchmark_unchanged=(agg["sha256"] == agg["sha256_after"] == CANONICAL_SHA))
    json.dump(freeze, open(os.path.join(OUT, "evidence_freeze.json"), "w"), indent=2)
    print("finalized runs:", [r["run_id"] for r in FREEZE["finalized_runs"]])
    print("excluded (active) runs:", FREEZE["excluded_runs"])
    print("benchmark SHA before/after:", agg["sha256"] == CANONICAL_SHA, agg["sha256_after"] == CANONICAL_SHA)


if __name__ == "__main__":
    main()
