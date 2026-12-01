"""
Paced sustained in-memory stress test of the canonical AERO-SHIELD pipeline.

Real MAVLinkListener (in-memory connection, as in the Benchmark V3 sustained
runner) -> either
  * "service": IDSService._process_event (telemetry tracker, event buffer,
    per-event forensic JSONL write, IDSEngine, alert store) = live path
    without the network socket, or
  * "engine":  IDSEngine.process_event only (= Benchmark V3 sustained path).

A producer thread feeds real pymavlink messages (HEARTBEAT / GLOBAL_POSITION_INT
/ SYS_STATUS rotation from the harness Drone) at a fixed target rate for a
fixed duration. Measured: offered and processed events/s, backlog (in-memory
connection queue = messages received but not yet processed), listener drops
and errors, per-event engine processing time (p50/p95/p99/max from the
engine's EventTiming), CPU of the listener/consumer thread and of the whole
process, and process RSS.

No project data is written: alert log, forensic events and evidence go to a
temporary directory. Detector code and thresholds are untouched. At >100
messages/s R005 (message-rate anomaly) is EXPECTED to fire: the stress stream
is, by definition, a flood from the detector's point of view.

Usage (from aero-shield/):
    .venv/bin/python reports/raw/tools/stress_inmemory.py [duration_s] [rate ...]
"""
import json, os, statistics, sys, tempfile, threading, time
from collections import Counter
from pathlib import Path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

from src.engine import IDSEngine                                  # noqa: E402
from src.core.ids_service import IDSService                       # noqa: E402
from src.alerting.forensic_capture import ForensicCapture         # noqa: E402
from src.ingestion.mavlink_listener import MAVLinkListener        # noqa: E402
from src.harness.harness import _InMemoryConnection               # noqa: E402
from src.harness.flight import Drone                              # noqa: E402

OUT = os.path.join(ROOT, "reports", "raw")
HZ = os.sysconf("SC_CLK_TCK")
TICK_S = 0.01


def thread_cpu_s(tid):
    try:
        f = open("/proc/self/task/%d/stat" % tid).read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / HZ
    except OSError:
        return None


def proc_cpu_s():
    f = open("/proc/self/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / HZ


def rss_mb():
    for line in open("/proc/self/status"):
        if line.startswith("VmRSS"):
            return int(line.split()[1]) / 1024.0


def pct(values, q):
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, int(round(q / 100.0 * (len(s) - 1))))]


def run(mode, rate, duration):
    tmp = tempfile.mkdtemp(prefix="aero_stress_")
    engine = IDSEngine()
    engine.alert_generator.log_file = Path(tmp) / "alerts.jsonl"      # keep project logs clean
    event_ms, alerts_by_rule = [], Counter()
    processed = [0]

    if mode == "service":
        service = IDSService(engine=engine)
        service.forensic_capture = ForensicCapture("stress", output_dir=tmp)

        def sink(event):
            for a in service._process_event(event):
                alerts_by_rule[a.rule_id] += 1
            t = engine.event_timings.get(event.event_id)
            if t is not None and t.total_processing_ms() is not None:
                event_ms.append(float(t.total_processing_ms()))
            processed[0] += 1
    else:
        def sink(event):
            for a in engine.process_event(event):
                alerts_by_rule[a.rule_id] += 1
            t = engine.event_timings.get(event.event_id)
            if t is not None and t.total_processing_ms() is not None:
                event_ms.append(float(t.total_processing_ms()))
            processed[0] += 1

    listener = MAVLinkListener("udp:127.0.0.1:0", drone_id="UAV-01", queue_maxsize=10000)
    conn = _InMemoryConnection()
    listener.connection = conn
    listener.register_callback(sink)
    listener.start()
    time.sleep(0.2)
    consumer_tid = listener._thread.native_id

    drone = Drone(system_id=1, drone_id="UAV-01")
    offered = [0]
    stop = threading.Event()

    def producer():
        per_tick = rate * TICK_S
        acc, k, nxt = 0.0, 0, time.perf_counter()
        while not stop.is_set():
            acc += per_tick
            while acc >= 1.0:
                kind = k % 3
                if kind == 0:
                    drone.move(5.0, drone.heading, dt=3.0 / rate)
                    conn.put(drone.gps())
                elif kind == 1:
                    conn.put(drone.heartbeat())
                else:
                    conn.put(drone.sys_status())
                k += 1
                offered[0] += 1
                acc -= 1.0
            nxt += TICK_S
            delay = nxt - time.perf_counter()
            if delay > 0:
                time.sleep(delay)

    samples = []
    c_proc0, c_thr0 = proc_cpu_s(), thread_cpu_s(consumer_tid)
    t0 = time.perf_counter()
    prod = threading.Thread(target=producer, name="stress-producer", daemon=True)
    prod.start()
    last_t, last_c, last_p = t0, c_thr0, 0
    while time.perf_counter() - t0 < duration:
        time.sleep(1.0)
        now = time.perf_counter()
        c = thread_cpu_s(consumer_tid)
        samples.append({"t": round(now - t0, 1), "offered": offered[0], "processed": processed[0],
                        "backlog": conn._q.qsize(), "rss_mb": round(rss_mb(), 1),
                        "consumer_cpu_pct": round((c - last_c) / (now - last_t) * 100.0, 1),
                        "processed_per_s": round((processed[0] - last_p) / (now - last_t), 1)})
        last_t, last_c, last_p = now, c, processed[0]
    stop.set()
    prod.join()
    t_feed_end = time.perf_counter()
    drain_deadline = time.time() + 60.0
    while conn._q.qsize() > 0 and time.time() < drain_deadline:
        time.sleep(0.05)
    time.sleep(0.2)
    t_end = time.perf_counter()
    stats = listener.get_stats()
    c_thr1, c_proc1 = thread_cpu_s(consumer_tid), proc_cpu_s()
    listener.stop()
    feed_s = t_feed_end - t0
    steady = samples[5:] if len(samples) > 10 else samples
    result = {
        "mode": mode, "target_rate_eps": rate, "feed_duration_s": round(feed_s, 2),
        "drain_after_feed_s": round(t_end - t_feed_end, 2),
        "offered_events": offered[0], "processed_events": processed[0],
        "offered_eps": round(offered[0] / feed_s, 1),
        "processed_eps_during_feed_mean": round(statistics.mean(s["processed_per_s"] for s in steady), 1),
        "processed_eps_overall": round(processed[0] / (t_end - t0), 1),
        "backlog_max": max(s["backlog"] for s in samples), "backlog_end_of_feed": samples[-1]["backlog"],
        "listener_messages_received": stats["messages_received"], "listener_events_emitted": stats["events_emitted"],
        "listener_events_dropped": stats["events_dropped"], "listener_errors": stats["errors"],
        "listener_callback_errors": stats["callback_errors"],
        "consumer_thread_cpu_s": round(c_thr1 - c_thr0, 2),
        "consumer_thread_cpu_pct_mean": round(statistics.mean(s["consumer_cpu_pct"] for s in steady), 1),
        "process_cpu_s_incl_producer": round(c_proc1 - c_proc0, 2),
        "rss_mb_start": samples[0]["rss_mb"], "rss_mb_max": max(s["rss_mb"] for s in samples),
        "processing_ms_samples": len(event_ms),
        "processing_ms_p50": round(pct(event_ms, 50), 4) if event_ms else None,
        "processing_ms_p95": round(pct(event_ms, 95), 4) if event_ms else None,
        "processing_ms_p99": round(pct(event_ms, 99), 4) if event_ms else None,
        "processing_ms_max": round(max(event_ms), 4) if event_ms else None,
        "alerts_by_rule": dict(alerts_by_rule),
        "per_second_samples": samples,
    }
    return result


def main():
    duration = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    rates = [int(r) for r in sys.argv[2:]] or [1000, 5000]
    results = []
    for mode in ("service", "engine"):
        for rate in rates:
            r = run(mode, rate, duration)
            results.append(r)
            print(json.dumps({k: v for k, v in r.items() if k != "per_second_samples"}), flush=True)
    doc = {"tool": "reports/raw/tools/stress_inmemory.py", "started_epoch": time.time(),
           "host": "i5-12450H WSL2 Ubuntu 22.04", "python": sys.version.split()[0],
           "duration_s_per_run": duration, "results": results}
    path = os.path.join(OUT, "stress_inmemory_%d.json" % int(time.time()))
    json.dump(doc, open(path, "w"), indent=2)
    print("wrote", os.path.relpath(path, ROOT))


if __name__ == "__main__":
    main()
