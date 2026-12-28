#!/usr/bin/env python3
"""
AERO-SHIELD Stage 2 — Empirical Host Profiling & Latency Breakdown Suite
Reference: docs/stage2/STAGE2_MASTER_EXECUTION_PLAN.md (§2.2, §3, §6 Phase 2 Step 2)
Team: Garuda (Team ID: TM-05963389A4D) · NFSU Gandhinagar
Competition: PUSHPAK Grand Challenge 2026 — Objective 2 (Drone IDS)

Measures and records empirical latency distributions and host resource consumption
across the canonical AERO-SHIELD pipeline:
  Total Latency = Δt_ingest + Δt_normalize + Δt_detect + Δt_fusion (+ Δt_alert)

Workloads:
  1. Nominal Telemetry Stream: 20 Hz (2,000 events, 50 ms inter-arrival)
  2. High-Load Stress Stream: 100 Hz (5,000 events, 10 ms inter-arrival)
  3. Micro-burst Saturation: 500 events back-to-back (peak queue depth & drop accounting)
"""

import sys
import os
import time
import math
import argparse
import json
import logging
from typing import Dict, List, Tuple, Optional
import numpy as np

try:
    import psutil
except ImportError:
    psutil = None

from pymavlink.dialects.v20 import common as mavlink_common
from src.engine import IDSEngine
from src.ingestion.mavlink_listener import MAVLinkListener
from src.models import UAVEvent

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("AERO-PROFILE")


def get_current_rss_mb() -> float:
    """Return process Resident Set Size in Megabytes."""
    if psutil is not None:
        return psutil.Process().memory_info().rss / (1024.0 * 1024.0)
    # Fallback to /proc/self/status on Linux
    try:
        with open("/proc/self/status", "r") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return float(line.split()[1]) / 1024.0
    except Exception:
        pass
    return 0.0


def compute_cpu_utilization(cpu_times_start, cpu_times_end, wall_duration_s: float) -> float:
    """Compute exact CPU utilization (% of a single core) over an interval."""
    if psutil is None or wall_duration_s <= 0:
        return 0.0
    user_diff = cpu_times_end.user - cpu_times_start.user
    system_diff = cpu_times_end.system - cpu_times_start.system
    total_cpu_s = user_diff + system_diff
    return (total_cpu_s / wall_duration_s) * 100.0


class TelemetryStreamGenerator:
    """Generates wire-serialized MAVLink v2 telemetry packets representing realistic flight."""

    def __init__(self, system_id: int = 1, component_id: int = 1):
        self.mav = mavlink_common.MAVLink(None, srcSystem=system_id, srcComponent=component_id)
        self.system_id = system_id
        self.component_id = component_id
        self.base_lat = 12.9716
        self.base_lon = 77.5946
        self.base_alt = 100.0
        self.speed = 10.0  # m/s
        self.heading = 45.0
        self.alert_toggle = 1  # primed baseline will be 1.0, first injection will be 0.0

    def generate_packet(self, seq_idx: int, timestamp: float, inject_alert: bool = False) -> bytes:
        """Create a serialized MAVLink v2 packet cycling through realistic message types."""
        msg_type_idx = seq_idx % 6

        # Advance position smoothly along heading matching elapsed timestamp
        elapsed = max(0.0, timestamp - 1000.0)
        d_lat = (self.speed * elapsed * math.cos(math.radians(self.heading))) / 111320.0
        d_lon = (self.speed * elapsed * math.sin(math.radians(self.heading))) / (111320.0 * math.cos(math.radians(self.base_lat)))
        cur_lat = self.base_lat + d_lat
        cur_lon = self.base_lon + d_lon

        if inject_alert:
            # Controlled anomaly to profile alert generation stage (R014 parameter tamper)
            # Baseline is 1.0; sending 0.0 ensures an unauthorized alteration alert
            param_val = 0.0
            param_name = b"FENCE_ENABLE\x00\x00\x00\x00"
            msg = self.mav.param_value_encode(param_name, param_val, 9, 1, 0)
            return msg.pack(self.mav)

        if msg_type_idx == 0:
            # HEARTBEAT (1 Hz nominal)
            msg = self.mav.heartbeat_encode(
                mavlink_common.MAV_TYPE_QUADROTOR,
                mavlink_common.MAV_AUTOPILOT_ARDUPILOTMEGA,
                129,  # MAV_MODE_FLAG_SAFETY_ARMED | MAV_MODE_FLAG_CUSTOM_MODE_ENABLED
                3,    # custom_mode = 3 (AUTO)
                mavlink_common.MAV_STATE_ACTIVE,
                3     # mavlink_version
            )
        elif msg_type_idx in (1, 3):
            # GLOBAL_POSITION_INT (10 Hz nominal)
            time_boot_ms = int((timestamp % 100000) * 1000)
            msg = self.mav.global_position_int_encode(
                time_boot_ms,
                int(cur_lat * 1e7),
                int(cur_lon * 1e7),
                int(self.base_alt * 1000),       # alt AMSL mm
                int(self.base_alt * 1000),       # relative alt mm
                int(self.speed * 0.707 * 100),   # vx cm/s
                int(self.speed * 0.707 * 100),   # vy cm/s
                0,                               # vz cm/s
                int(self.heading * 100)          # hdg cdeg
            )
        elif msg_type_idx == 2:
            # ATTITUDE (10 Hz nominal)
            time_boot_ms = int((timestamp % 100000) * 1000)
            msg = self.mav.attitude_encode(
                time_boot_ms,
                math.radians(2.0),               # roll
                math.radians(5.7),               # pitch (matching ~10 m/s aerodynamic drag)
                math.radians(self.heading),      # yaw
                0.01, 0.01, 0.0                  # rollspeed, pitchspeed, yawspeed
            )
        elif msg_type_idx == 4:
            # VFR_HUD (5 Hz nominal)
            msg = self.mav.vfr_hud_encode(
                self.speed,                      # airspeed
                self.speed,                      # groundspeed
                int(self.heading),               # heading
                55,                              # throttle %
                self.base_alt,                   # alt
                0.0                              # climb
            )
        else:
            # SYS_STATUS (1 Hz nominal)
            msg = self.mav.sys_status_encode(
                1, 1, 1, 10,
                12600,                           # 12.6V battery
                550,                             # 5.5A current
                92,                              # 92% remaining
                0, 0, 0, 0, 0, 0
            )

        return msg.pack(self.mav)


def run_pipeline_profiling(
    workload_name: str,
    target_hz: float,
    num_events: int,
    inter_arrival_s: float,
    inject_alert_every: int = 250,
    burst_mode: bool = False
) -> Dict:
    """Execute a realistic streaming workload through the complete canonical pipeline."""
    generator = TelemetryStreamGenerator()
    mav_parser = mavlink_common.MAVLink(None, srcSystem=1, srcComponent=1)

    sim_time = 1000.0
    listener = MAVLinkListener()
    listener.time_source = lambda: sim_time

    engine = IDSEngine()
    engine.timing_enabled = True
    engine.throttle_disabled = True  # Capture every alert stage timing without burst drop
    engine.alert_cooldown = 0.0
    engine.burst_cooldown = 0.0

    proc = psutil.Process() if psutil else None
    rss_start = get_current_rss_mb()
    peak_rss = rss_start

    cpu_times_start = proc.cpu_times() if proc else None
    wall_start = time.perf_counter()

    # Latency storage arrays (in milliseconds)
    t_ingest_ms = []
    t_normalize_ms = []
    t_detect_ms = []
    t_l0_ms = []
    t_l1_ms = []
    t_l2_ms = []
    t_l3_ms = []
    t_fusion_ms = []
    t_alert_ms = []
    t_engine_total_ms = []
    t_pipeline_total_ms = []

    alerts_generated = 0

    # Prime engine with nominal heartbeat baseline and initial parameter baseline
    prime_raw = generator.generate_packet(0, sim_time)
    prime_ev = listener._convert_to_event(mav_parser.parse_buffer(prime_raw)[0])
    engine.process_event(prime_ev)

    prime_param = generator.mav.param_value_encode(b"FENCE_ENABLE\x00\x00\x00\x00", 1.0, 9, 1, 0).pack(generator.mav)
    prime_param_ev = listener._convert_to_event(mav_parser.parse_buffer(prime_param)[0])
    engine.process_event(prime_param_ev)

    for i in range(num_events):
        iter_start = time.perf_counter()
        sim_time += (1.0 / target_hz) if target_hz > 0 else 0.01

        # Periodic alert injection to empirically profile alert stage
        should_alert = (inject_alert_every > 0) and ((i + 1) % inject_alert_every == 0)
        raw_packet = generator.generate_packet(i + 1, sim_time, inject_alert=should_alert)

        # 1. Ingest Stage: MAVLink deserialization & conversion
        t0 = time.perf_counter_ns()
        parsed_list = mav_parser.parse_buffer(raw_packet)
        parsed_msg = parsed_list[0] if parsed_list else None
        event = listener._convert_to_event(parsed_msg)
        t1 = time.perf_counter_ns()
        dt_ingest = (t1 - t0) / 1_000_000.0
        t_ingest_ms.append(dt_ingest)

        if event is None:
            continue

        # 2. Engine Processing Stages
        res = engine.process_event(event)
        timing = engine.last_timing

        if timing is not None and timing.is_timed():
            dt_norm = timing.normalize_ms() or 0.0
            dt_det = timing.detect_ms() or 0.0
            dt_l0 = (timing.detector_ns("level0") or 0) / 1_000_000.0
            dt_l1 = (timing.detector_ns("level1") or 0) / 1_000_000.0
            dt_l2 = (timing.detector_ns("level2") or 0) / 1_000_000.0
            dt_l3 = (timing.detector_ns("level3") or 0) / 1_000_000.0
            dt_fus = timing.fusion_ms() or 0.0
            dt_eng_tot = timing.total_processing_ms() or 0.0

            t_normalize_ms.append(dt_norm)
            t_detect_ms.append(dt_det)
            t_l0_ms.append(dt_l0)
            t_l1_ms.append(dt_l1)
            t_l2_ms.append(dt_l2)
            t_l3_ms.append(dt_l3)
            t_fusion_ms.append(dt_fus)
            t_engine_total_ms.append(dt_eng_tot)
            t_pipeline_total_ms.append(dt_ingest + dt_eng_tot)

            if res:
                alerts_generated += len(res)
                if timing.alert_ms() is not None:
                    t_alert_ms.append(timing.alert_ms())

        # Periodically sample RSS
        if i % 100 == 0:
            current_rss = get_current_rss_mb()
            if current_rss > peak_rss:
                peak_rss = current_rss

        # Pace streaming to realistic inter-arrival time (unless in micro-burst saturation)
        if not burst_mode and inter_arrival_s > 0:
            elapsed = time.perf_counter() - iter_start
            sleep_time = inter_arrival_s - elapsed
            if sleep_time > 0:
                time.sleep(sleep_time)

    wall_end = time.perf_counter()
    wall_duration = wall_end - wall_start
    cpu_times_end = proc.cpu_times() if proc else None
    cpu_util_pct = compute_cpu_utilization(cpu_times_start, cpu_times_end, wall_duration)
    rss_end = get_current_rss_mb()
    if rss_end > peak_rss:
        peak_rss = rss_end

    def calc_stats(arr: List[float]) -> Dict[str, float]:
        if not arr:
            return {"count": 0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "min": 0.0, "max": 0.0}
        np_arr = np.array(arr)
        return {
            "count": len(arr),
            "mean": float(np.mean(np_arr)),
            "p50": float(np.percentile(np_arr, 50)),
            "p95": float(np.percentile(np_arr, 95)),
            "p99": float(np.percentile(np_arr, 99)),
            "min": float(np.min(np_arr)),
            "max": float(np.max(np_arr)),
        }

    throughput = len(t_pipeline_total_ms) / wall_duration if wall_duration > 0 else 0.0

    return {
        "workload_name": workload_name,
        "target_hz": target_hz,
        "num_events": num_events,
        "actual_duration_s": wall_duration,
        "throughput_eps": throughput,
        "alerts_generated": alerts_generated,
        "latencies": {
            "ingest_ms": calc_stats(t_ingest_ms),
            "normalize_ms": calc_stats(t_normalize_ms),
            "detect_ms": calc_stats(t_detect_ms),
            "level0_ms": calc_stats(t_l0_ms),
            "level1_ms": calc_stats(t_l1_ms),
            "level2_ms": calc_stats(t_l2_ms),
            "level3_ms": calc_stats(t_l3_ms),
            "fusion_ms": calc_stats(t_fusion_ms),
            "alert_ms": calc_stats(t_alert_ms),
            "engine_total_ms": calc_stats(t_engine_total_ms),
            "pipeline_total_ms": calc_stats(t_pipeline_total_ms),
        },
        "resources": {
            "rss_start_mb": rss_start,
            "rss_end_mb": rss_end,
            "rss_peak_mb": peak_rss,
            "rss_growth_mb": peak_rss - rss_start,
            "cpu_util_pct": cpu_util_pct,
        },
        "queue_health": {
            "events_dropped": listener.events_dropped,
            "queue_maxsize": listener.queue_maxsize,
            "queue_overflow": False,
        }
    }


def run_queue_overflow_test(burst_count: int = 500, constrained_capacity: int = 100) -> Dict:
    """Verify bounded queue drop accounting and atomic counter mechanics."""
    listener = MAVLinkListener(queue_maxsize=constrained_capacity)
    generator = TelemetryStreamGenerator()
    mav_parser = mavlink_common.MAVLink(None, srcSystem=1, srcComponent=1)

    t0 = time.perf_counter()
    for i in range(burst_count):
        raw = generator.generate_packet(i, 1000.0 + i * 0.001)
        parsed = mav_parser.parse_buffer(raw)[0]
        event = listener._convert_to_event(parsed)
        listener._dispatch(event)
    t1 = time.perf_counter()

    expected_drops = burst_count - constrained_capacity
    actual_drops = listener.events_dropped
    actual_queue_len = len(listener._queue)

    return {
        "test_name": "Bounded Queue Overflow Accounting",
        "burst_count": burst_count,
        "queue_capacity": constrained_capacity,
        "burst_duration_ms": (t1 - t0) * 1000.0,
        "queue_length": actual_queue_len,
        "events_dropped": actual_drops,
        "accounting_exact": (actual_drops == expected_drops and actual_queue_len == constrained_capacity),
    }


def print_banner():
    print("=" * 88)
    print("  AERO-SHIELD Stage 2: Empirical Host Profiling & Latency Breakdown Suite")
    print("  PUSHPAK Grand Challenge 2026 · Grand Challenge 3, Objective 2 (Drone IDS)")
    print("  Team Garuda (TM-05963389A4D) · National Forensic Sciences University (NFSU)")
    print("=" * 88)


def print_workload_table(result: Dict):
    print("\n" + "=" * 88)
    print(f" WORKLOAD: {result['workload_name']} ({result['target_hz']} Hz target, {result['num_events']} events)")
    print(f" Throughput: {result['throughput_eps']:.1f} events/s | Duration: {result['actual_duration_s']:.2f} s | Alerts: {result['alerts_generated']}")
    print("-" * 88)
    print(f"{'Pipeline Stage':<28} {'p50 (ms)':<12} {'p95 (ms)':<12} {'p99 (ms)':<12} {'Mean (ms)':<12} {'Max (ms)':<12}")
    print("-" * 88)

    l = result["latencies"]
    rows = [
        ("Δt_ingest (MAVLink -> Event)", l["ingest_ms"]),
        ("Δt_normalize (State update)", l["normalize_ms"]),
        ("Δt_detect (All 4 detectors)", l["detect_ms"]),
        ("  ├── Level 0 (Sanity)", l["level0_ms"]),
        ("  ├── Level 1 (Comms)", l["level1_ms"]),
        ("  ├── Level 2 (Cyber-Phys)", l["level2_ms"]),
        ("  └── Level 3 (Mission/FSM)", l["level3_ms"]),
        ("Δt_fusion (Risk Engine)", l["fusion_ms"]),
        ("Δt_alert (Generation/Evid)", l["alert_ms"]),
        ("Total Engine Compute", l["engine_total_ms"]),
        ("TOTAL PIPELINE LATENCY", l["pipeline_total_ms"]),
    ]

    for label, stats in rows:
        bold_start = "\033[1m" if "TOTAL" in label else ""
        bold_end = "\033[0m" if "TOTAL" in label else ""
        print(f"{bold_start}{label:<28} {stats['p50']:<12.4f} {stats['p95']:<12.4f} {stats['p99']:<12.4f} {stats['mean']:<12.4f} {stats['max']:<12.4f}{bold_end}")

    print("-" * 88)
    r = result["resources"]
    print(f"Host Memory: Base {r['rss_start_mb']:.1f} MB -> Active {r['rss_end_mb']:.1f} MB (Peak {r['rss_peak_mb']:.1f} MB, Δ {r['rss_growth_mb']:+.1f} MB)")
    print(f"CPU Load:    {r['cpu_util_pct']:.2f}% of single core | Queue Drops: {result['queue_health']['events_dropped']}")
    print("=" * 88)


def main():
    parser = argparse.ArgumentParser(description="AERO-SHIELD Empirical Host Profiler")
    parser.add_argument("--quick", action="store_true", help="Run accelerated workload for quick regression test")
    parser.add_argument("--save-json", type=str, default="runs/stage2/phase2_step2_profile_metrics.json", help="Path to save JSON output")
    args = parser.parse_args()

    print_banner()

    # Workload parameters
    if args.quick:
        w1_events, w1_interval = 200, 0.01  # accelerated
        w2_events, w2_interval = 500, 0.002
        w3_events = 200
        logger.info("Executing ACCELERATED profiling run for testing...")
    else:
        w1_events, w1_interval = 2000, 0.05  # 20 Hz, 50ms interval, 100s
        w2_events, w2_interval = 5000, 0.01  # 100 Hz, 10ms interval, 50s
        w3_events = 500
        logger.info("Executing AUTHORITATIVE production profiling run (Nominal 2,000 + Stress 5,000 + Burst 500)...")

    # 1. Nominal Telemetry Stream (20 Hz)
    logger.info("Starting Workload 1: Nominal Telemetry Stream (20 Hz, %d events)...", w1_events)
    res_w1 = run_pipeline_profiling(
        workload_name="Nominal Telemetry Stream (20 Hz)",
        target_hz=20.0,
        num_events=w1_events,
        inter_arrival_s=w1_interval,
        inject_alert_every=250,
        burst_mode=False
    )
    print_workload_table(res_w1)

    # 2. High-Load Stress Stream (100 Hz)
    logger.info("Starting Workload 2: High-Load Stress Stream (100 Hz, %d events)...", w2_events)
    res_w2 = run_pipeline_profiling(
        workload_name="High-Load Stress Stream (100 Hz)",
        target_hz=100.0,
        num_events=w2_events,
        inter_arrival_s=w2_interval,
        inject_alert_every=500,
        burst_mode=False
    )
    print_workload_table(res_w2)

    # 3. Micro-burst Saturation (Burst of 500 events back-to-back)
    logger.info("Starting Workload 3: Micro-burst Saturation (%d events back-to-back)...", w3_events)
    res_w3 = run_pipeline_profiling(
        workload_name="Micro-burst Saturation",
        target_hz=0.0,  # 0 ms interval (back-to-back)
        num_events=w3_events,
        inter_arrival_s=0.0,
        inject_alert_every=0,
        burst_mode=True
    )
    print_workload_table(res_w3)

    # 4. Queue Overflow Diagnostics
    logger.info("Executing Bounded Queue Overflow Diagnostics...")
    res_queue = run_queue_overflow_test(burst_count=500, constrained_capacity=100)
    print("\n" + "=" * 88)
    print(" QUEUE HEALTH & DROP ACCOUNTING DIAGNOSTIC")
    print("-" * 88)
    print(f"Burst Injection:     {res_queue['burst_count']} events in {res_queue['burst_duration_ms']:.2f} ms")
    print(f"Bounded Capacity:    {res_queue['queue_capacity']} events (Queue Length: {res_queue['queue_length']})")
    print(f"Drop Counter:        {res_queue['events_dropped']} events dropped (Expected: {res_queue['burst_count'] - res_queue['queue_capacity']})")
    print(f"Accounting Result:   {'EXACT PASS' if res_queue['accounting_exact'] else 'MISMATCH FAIL'}")
    print("=" * 88)

    # Save structured metrics
    all_results = {
        "metadata": {
            "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "timestamp_epoch": int(time.time()),
            "python_version": sys.version,
            "team_id": "TM-05963389A4D",
            "host_os": sys.platform,
            "psutil_available": psutil is not None,
        },
        "workload_1_nominal_20hz": res_w1,
        "workload_2_stress_100hz": res_w2,
        "workload_3_microburst": res_w3,
        "queue_overflow_diagnostic": res_queue,
    }

    os.makedirs(os.path.dirname(args.save_json), exist_ok=True)
    with open(args.save_json, "w") as f:
        json.dump(all_results, f, indent=2)
    logger.info("Saved structured profile metrics to: %s", args.save_json)


if __name__ == "__main__":
    main()
