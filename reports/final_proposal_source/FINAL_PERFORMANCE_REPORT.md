# AERO-SHIELD: final performance report

Raw source material.

**Sources:**
- `reports/raw/resource_live_1790369834.json` (primary live profile)
- `resource_live_1790369050.json` (earlier 120.8 s profile)
- `stress_inmemory_1790370892.json`
- `RESOURCE_SUMMARY.csv`
- MASTER §11

**Tools:** `reports/raw/tools/measure_live_resources.py`, `reports/raw/tools/stress_inmemory.py`.

**Platform:** Intel Core i5-12450H laptop, WSL2 Ubuntu 22.04.5, Python 3.11.16. **No embedded, ARM or companion-computer measurement exists.**

## 1. Live SITL resource profile (primary)

| Item | Value |
|---|---|
| Duration | **630.3 s** continuous |
| Sampling | `/proc` every 1 s; API every 10 s (**64 API samples**) |
| Vehicle state | landed, disarmed, AUTO. Stream rates are fixed by the router, so the event rate equals the in-flight rate. **This is not an airborne profile.** |
| Events processed | **11,102** → **17.6 events/s** (17.614) |
| Dropped / queue / errors / callback errors | **0 / 0 / 0 / 0 at all 64 samples** |

| Process | CPU % of one core, mean / max | CPU seconds | RSS mean / max |
|---|---|---|---|
| **AERO-SHIELD IDS** (`main.py live-api`: listener + engine + FastAPI, including serving dashboard polls) | **1.15% / 15.6%** | 6.72 | **89.2 MB / 89.8 MB** |
| MAVLink router | 0.09% / 5.2% | 0.56 | 33.7 MB |
| ArduCopter SITL (reference only, not part of the IDS) | 12.9% / 98.6% | 73.88 | 8.8 MB |

Earlier consistent measurement (120.8 s, `resource_live_1790369050.json`):
- IDS 0.95% mean / 7.6% max, 87.1 MB, 2,128 events (17.6 events/s), 0 drops;
- router 0.09%, 33.7 MB;
- SITL 12.68%.

**Not measured:**
- the Streamlit dashboard process itself;
- an airborne profile;
- disk I/O. Logs grow ~0.85 MB per minute of live telemetry: a 72-minute run wrote 102,888 events = 62 MB.

## 2. Paced in-memory stress test (synthetic)

**Setup:**
- 60 s per run.
- A **real `MAVLinkListener`** on an **in-memory connection** (no socket).
- Messages (HEARTBEAT, GLOBAL_POSITION_INT, SYS_STATUS) are produced by the harness `Drone` at a paced offered rate.
- Forensic logs were written to a temporary directory. The benchmark SHA was unchanged before and after.

**Paths:**
- **service** = full live service path without the socket (telemetry tracker, event buffer, per-event forensic JSONL write, engine);
- **engine** = the Benchmark V3 sustained path (IDSEngine only).

**Measurement notes:**
- CPU is the **listener/consumer thread only** (the producer thread is excluded).
- RSS is process-wide. The four runs were sequential in one process, so later runs start from a higher baseline (first run started at 71.5 MB).

| Run | Offered → processed events/s | Events processed | Dropped / errors / cb errors | Backlog max | Consumer CPU (% one core) | RSS max | Processing p50 / p95 / p99 / max (ms) |
|---|---|---|---|---|---|---|---|
| service @ 1,000 | 1,000.0 → 1,000.0 | 60,040 (100%) | 0 / 0 / 0 | 10 | **11.7%** | 85.6 MB | 0.021 / 0.052 / 0.075 / 0.99 |
| service @ 5,000 | 4,999.9 → 5,000.1 | 300,300 (100%) | 0 / 0 / 0 | 156 | **43.0%** | 128.5 MB | 0.017 / 0.040 / 0.055 / 1.13 |
| engine @ 1,000 | 1,000.0 → 1,000.0 | 60,050 (100%) | 0 / 0 / 0 | 0 | 5.4% | 123.3 MB | 0.019 / 0.059 / 0.079 / 0.78 |
| engine @ 5,000 | 5,000.0 → 5,000.2 | 300,300 (100%) | 0 / 0 / 0 | 0 | 16.4% | 130.1 MB | 0.014 / 0.035 / 0.057 / 1.51 |

**Interpretation limits:**
- The stream is **synthetic and in-memory**. It is not MAVLink over UDP and not SITL.
- Per-event processing here (p95 ≤ 0.059 ms) is lower than the benchmark per-scenario p95 (0.16–0.65 ms) because the stream is simple and repetitive. Use the benchmark values for per-scenario claims.
- Headroom versus live: live ~17.6 events/s; stress 5,000 events/s ≈ 280× the live rate, on this laptop.

**Stress-stream alerts are artefacts, not detections.** Each run raised:
- **R005 ×1**: expected; > 100 msg/s is by definition a flood.
- **R001 ×30** and **R009 ×30**: artefacts. The stream carries GPS at 333–1,667 Hz delivered in 10 ms batches, so consecutive positions have receive timestamps µs apart. Tiny displacements divided by µs gaps give "impossible" speeds of ≈128–139 m/s. 30 = the 2 s per-rule suppression over 60 s.

Real ArduPilot GPS is 5 Hz, and no such alert occurred in 3.24 h live. This shows R001 depends on receive-time spacing when GPS arrives in unrealistic bursts. It was not changed (frozen semantics). **Do not present stress-stream R001/R009 as real detections.**

## 3. Benchmark-level computational figures (canonical V3)

| Measurement | Values |
|---|---|
| Per-scenario engine processing | p95 0.16–0.65 ms; max 1.1–3.4 ms; CPU 0.0–0.64 s per scenario |
| Sustained (as fast as possible, in-memory) | 400 / 3,017 / 3,037 events in 0.238 / 1.294 / 0.026 s → **1,679 / 2,332 / 115,448 events/s**; 0 dropped; p95 0.87 / 0.70 / 0.70 ms; p99 ≤ 1.05 ms; max 7.29 ms |

## 4. Allowed vs forbidden statements

| Allowed | Forbidden |
|---|---|
| "~1.2% of one CPU core on average and < 90 MB RAM while monitoring live SITL telemetry at 17.6 events/s on a laptop" | "runs on a Raspberry Pi / companion computer" (not measured) |
| "sustained 5,000 events/s for 60 s in an in-memory paced test with 0 drops" | "handles 5,000 MAVLink packets/s over the network" |
| "per-event processing p95 below 1 ms" | "detection latency below 1 ms" |
| "short synthetic sustained runs reached 1.7k–115k events/s" | "3,306–76,373 events/s", "~50 MB", "< 5% CPU" (stale draft values) |

## 5. Gaps

- No embedded / ARM / companion-computer measurement.
- No airborne live profile.
- No dashboard process profile.
- No network-level (UDP) load test.
- No long-duration (hours) memory-growth test beyond the 4,280 s run (whose final counters show 0 drops).
