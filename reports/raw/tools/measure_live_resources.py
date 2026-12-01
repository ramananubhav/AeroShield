"""
Measure CPU and memory of the running live stack (read-only, /proc sampling).

Samples the AERO-SHIELD IDS (main.py live-api), the MAVLink router and the
ArduCopter SITL binary once per second and reads the IDS event counters from
the API at start and end. Writes reports/raw/resource_live_<epoch>.json.

Usage (from aero-shield/, stack running):
    .venv/bin/python reports/raw/tools/measure_live_resources.py [seconds]
"""
import json, os, statistics, sys, time, urllib.request

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PATTERNS = {"ids": "main.py live-api", "router": "scripts/mavlink_router.py",
            "sitl_arducopter": "build/sitl/bin/arducopter"}
HZ = os.sysconf("SC_CLK_TCK")


def find_pid(pattern):
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cmd = open("/proc/%s/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode(errors="ignore")
        except OSError:
            continue
        if pattern in cmd and "measure_live_resources" not in cmd and not cmd.startswith("bash"):
            return int(pid)
    return None


def cpu_ticks(pid):
    f = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
    return int(f[11]) + int(f[12])          # utime + stime


def rss_mb(pid):
    for line in open("/proc/%d/status" % pid):
        if line.startswith("VmRSS"):
            return int(line.split()[1]) / 1024.0
    return None


def api_status():
    with urllib.request.urlopen("http://localhost:5000/api/ids/status", timeout=3) as r:
        return json.load(r)


def main():
    duration = float(sys.argv[1]) if len(sys.argv) > 1 else 120.0
    pids = {k: find_pid(p) for k, p in PATTERNS.items()}
    pids = {k: v for k, v in pids.items() if v}
    s0 = api_status()
    last = {k: cpu_ticks(p) for k, p in pids.items()}
    first = dict(last)
    samples = {k: {"cpu": [], "rss": []} for k in pids}
    api_samples = []            # every 10 s: events, dropped, queue, errors
    t_start = t_prev = time.time()
    n = 0
    while time.time() - t_start < duration:
        time.sleep(1.0)
        n += 1
        now = time.time()
        for k, p in pids.items():
            c = cpu_ticks(p)
            samples[k]["cpu"].append((c - last[k]) / HZ / (now - t_prev) * 100.0)
            samples[k]["rss"].append(rss_mb(p))
            last[k] = c
        t_prev = now
        if n % 10 == 0:
            try:
                s = api_status()
                ls = s["listener_stats"]
                api_samples.append({"t": round(now - t_start, 1), "events": s["message_count"],
                                    "dropped": ls.get("events_dropped"), "queue": ls.get("queue_size"),
                                    "errors": ls.get("errors"), "callback_errors": ls.get("callback_errors"),
                                    "heartbeat_age_s": ls.get("heartbeat_age_s")})
            except Exception as exc:
                api_samples.append({"t": round(now - t_start, 1), "api_error": str(exc)})
    s1 = api_status()
    elapsed = time.time() - t_start
    result = {
        "host": "i5-12450H WSL2 Ubuntu 22.04",
        "measured_at_epoch": t_start, "duration_s": round(elapsed, 1),
        "ids_events_delta": s1["message_count"] - s0["message_count"],
        "ids_dropped_end": s1["listener_stats"].get("events_dropped"),
        "ids_queue_size_end": s1["listener_stats"].get("queue_size"),
        "ids_errors_end": s1["listener_stats"].get("errors"),
        "ids_callback_errors_end": s1["listener_stats"].get("callback_errors"),
        "ids_queue_size_max_sampled": max((a.get("queue") or 0) for a in api_samples) if api_samples else None,
        "ids_dropped_max_sampled": max((a.get("dropped") or 0) for a in api_samples) if api_samples else None,
        "api_samples_10s": api_samples,
        "vehicle_mode": s1["telemetry"].get("flight_mode"), "vehicle_armed": s1["telemetry"].get("armed"),
        "vehicle_relative_alt_m": s1["telemetry"].get("relative_alt"),
        "processes": {k: {"pid": p,
                          "cpu_seconds": round((last[k] - first[k]) / HZ, 3),
                          "cpu_percent_one_core_mean": round(statistics.mean(samples[k]["cpu"]), 2),
                          "cpu_percent_one_core_max": round(max(samples[k]["cpu"]), 2),
                          "rss_mb_mean": round(statistics.mean(samples[k]["rss"]), 1),
                          "rss_mb_max": round(max(samples[k]["rss"]), 1)} for k, p in pids.items()},
    }
    path = os.path.join(OUT, "resource_live_%d.json" % int(t_start))
    json.dump(result, open(path, "w"), indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
