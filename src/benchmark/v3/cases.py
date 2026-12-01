"""
AERO-SHIELD Benchmark v3 — benchmark case builders

Benign-only FP streams and sustained/throughput streams (low / nominal /
bursty rates), all deterministic inputs. The benign FP evaluation reuses the
Step 8 benign flight; sustained streams feed the canonical pipeline (real
MAVLinkListener -> IDSEngine) as fast as possible so throughput, queue
behaviour, drops and processing percentiles are measured honestly.

Step 10B adds the canonical deterministic attack scenario registry
(``DETERMINISTIC_ATTACK_SCENARIOS``): one evaluated scenario each for
R002/R003/R005/R010/R011/R014, built through ``build_step10b_scenario``.
"""

import time
from typing import Callable, Dict, List

from pymavlink.dialects.v20 import common as _mav_common

from src.engine import IDSEngine
from src.ingestion.mavlink_listener import MAVLinkListener
from src.harness.harness import _InMemoryConnection
from src.harness.flight import Drone
from src.harness.scenarios import (
    ActiveScenario,
    ActiveScenarioConfig,
    HarnessStep,
    build_active_scenario,
)

BENIGN_TEST_SECONDS = 4.0        # used by pytest (keep the suite fast)
BENIGN_FORMAL_SECONDS = 30.0     # formal benchmark run


class _SinkCtx:
    """Canonical sink: listener callback -> IDSEngine + counters/timings."""

    def __init__(self, engine: IDSEngine):
        self.engine = engine
        self.processed = 0
        self.alert_count = 0
        self.event_ms: List[float] = []
        engine.on_alert = self._on_alert

    def sink(self, event):
        self.processed += 1
        self.engine.process_event(event)
        timing = self.engine.event_timings.get(event.event_id)
        if timing is not None and timing.total_processing_ms() is not None:
            self.event_ms.append(float(timing.total_processing_ms()))

    def _on_alert(self, alert):  # noqa: D401
        self.alert_count += 1


class SustainedResult:
    def __init__(self, mode: str, ctx: _SinkCtx, stats: dict, wall_s: float,
                 cpu_s: float, peak_bytes: int, messages: int):
        self.mode = mode
        self.events_emitted = stats["events_emitted"]
        self.events_received = stats["messages_received"]
        self.events_processed = ctx.processed
        self.events_dropped = stats["events_dropped"]
        self.queue_size_max = stats["queue_size"]
        self.alert_count = ctx.alert_count
        self.event_ms = list(ctx.event_ms)
        self.wall_seconds = wall_s
        self.cpu_seconds = cpu_s
        self.peak_bytes = peak_bytes
        self.messages = messages
        self.events_per_sec = (self.events_processed / wall_s
                               if wall_s > 0 else None)

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "events_emitted": self.events_emitted,
            "events_received": self.events_received,
            "events_processed": self.events_processed,
            "events_dropped": self.events_dropped,
            "alert_count": self.alert_count,
            "queue_size_max_live": self.queue_size_max,
            "wall_seconds": round(self.wall_seconds, 4),
            "cpu_seconds": round(self.cpu_seconds, 4),
            "peak_bytes": self.peak_bytes,
            "events_per_sec": round(self.events_per_sec, 3)
            if self.events_per_sec else None,
        }


class SustainedRunner:
    """Feeds a scripted MAVLink stream into the canonical pipeline un-paced."""

    def __init__(self, listener_factory: Callable[[], MAVLinkListener] = None):
        self.engine = IDSEngine()
        self.listener = (listener_factory or self._default_listener)()
        self.listener.connection = _InMemoryConnection()
        self.ctx = _SinkCtx(self.engine)
        self.listener.register_callback(self.ctx.sink)
        self.listener.start()

    @staticmethod
    def _default_listener() -> MAVLinkListener:
        return MAVLinkListener("udp:127.0.0.1:0", drone_id="UAV-01",
                               queue_maxsize=10000)

    def run(self, stream: List[HarnessStep]) -> SustainedResult:
        import tracemalloc
        n_msgs = sum(1 for s in stream if s.message is not None)
        tracemalloc.start()
        t0 = time.perf_counter()
        c0 = time.process_time()
        for s in stream:
            if s.message is not None:
                self.listener.connection.put(s.message)
        # Drain: every fed message MUST surface as a processed event.
        deadline = time.time() + 30.0
        while time.time() < deadline and self.ctx.processed < n_msgs:
            time.sleep(0.002)
        wall = time.perf_counter() - t0
        cpu = time.process_time() - c0
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return SustainedResult("", self.ctx,
                               self.listener.get_stats(), wall, cpu,
                               peak, n_msgs)

    def run_modes(self, streams: Dict[str, List[HarnessStep]]) -> List[SustainedResult]:
        results = []
        for mode, stream in streams.items():
            res = self.run(stream)
            res.mode = mode
            results.append(res)
        return results

    def close(self):
        try:
            self.listener.stop()
        except Exception:
            pass


def build_sustained_streams() -> Dict[str, List[HarnessStep]]:
    """Deterministic low / nominal / bursty telemetry streams (as steps)."""
    drone = Drone(system_id=1, drone_id="UAV-01")
    low, nominal, bursty = [], [], []

    def tick_low(k):
        # 0.25 s cadence: alternating heartbeat / GPS
        t = k * 0.25
        if k % 2 == 0:
            drone.move(4.0, drone.heading, dt=0.25)
            return [HarnessStep(t, drone.gps())]
        return [HarnessStep(t, drone.heartbeat())]

    def tick_nominal(k):
        # 20 Hz cadence: rotating heartbeat / GPS / sys_status
        t = k * 0.05
        kind = k % 3
        if kind == 0:
            drone.move(4.0, drone.heading, dt=0.15)
            return [HarnessStep(t, drone.gps())]
        if kind == 1:
            return [HarnessStep(t, drone.heartbeat())]
        return [HarnessStep(t, drone.sys_status())]

    for k in range(400):
        low += tick_low(k)
    for k in range(3000):
        nominal += tick_nominal(k)

    rx = 0.0
    for b in range(30):                     # 30 bursts
        burst_at = rx
        for j in range(50):                 # 50 messages back-to-back
            t = burst_at                        # same virtual instant
            jj = j % 3
            if jj == 0:
                drone.move(4.0, drone.heading, dt=0.05)
                bursty.append(HarnessStep(t, drone.gps()))
            elif jj == 1:
                bursty.append(HarnessStep(t, drone.heartbeat()))
            else:
                bursty.append(HarnessStep(t, drone.sys_status()))
        rx += 0.5                           # 0.5 s dead silence between bursts
    return {"low-rate": low, "nominal-rate": nominal, "bursty": bursty}


def build_benign_scenario(duration_s: float):
    """Benign-only stream (attack window disabled)."""
    return build_active_scenario("ACT-A01", attack_s=0.0, recovery_s=0.0,
                                 baseline_s=duration_s)


#: Attack-vector coverage matrix (canonical R001-R014 mapping only).
VECTOR_COVERAGE_MAP = [
    ("communication-anomaly",     "COMMUNICATION", ("R001", "R004", "R005", "R010", "R012")),
    ("navigation-anomaly",        "NAVIGATION",    ("R001", "R002", "R003", "R009", "R011")),
    ("command-control-anomaly",   "COMMAND",       ("R006", "R008")),
    ("telemetry-manipulation",    "TELEMETRY",     ("R007", "R009")),
    ("mission-deviation",         "MISSION",       ("R013",)),
    ("battery-system-anomaly",    "TELEMETRY",     ("R007",)),
    ("cyber-physical-inconsistency", "NAVIGATION", ("R009",)),
    ("configuration-parameter-anomaly", "COMMAND", ("R008", "R014")),
]


def coverage_rows(records: List[dict]) -> List[dict]:
    """Map benchmarked scenarios onto the canonical vector matrix."""
    by_scenario = {}
    for rec in records:
        if rec.get("record_type") == "protocol":
            continue
        if rec["source_type"] not in ("deterministic-synthetic",
                                      "active-mavlink-loopback"):
            continue
        if rec["benchmark_class"] != "detection-validation":
            continue
        by_scenario[rec["scenario_id"]] = rec

    rows = []
    for vector, category, rules in VECTOR_COVERAGE_MAP:
        scenarios = [sid for sid, rec in by_scenario.items()
                     if rec["attack_category"] == category]
        exercised_rules = sorted({r for sid, rec in by_scenario.items()
                                  if rec["attack_category"] == category
                                  for r in rec["per_rule"] if rec["per_rule"][r]["expected"]})
        detected = sorted({r for sid, rec in by_scenario.items()
                           if rec["attack_category"] == category
                           for r in rec["per_rule"]
                           if rec["per_rule"][r]["expected"] and rec["per_rule"][r]["tp"]})
        rows.append({
            "vector": vector,
            "category": category,
            "scenarios": sorted(scenarios),
            "canonical_rules": list(rules),
            "exercised_rules": exercised_rules,
            "detected_rules": detected,
            "exercised": bool(scenarios),
            "detected": bool(detected) if scenarios else False,
        })
    return rows


# ---------------------------------------------------------------------------
# Step 10B — canonical deterministic attack scenarios (R002/R003/R005/R010/
# R011/R014). Each scenario is a deterministic BASELINE -> ATTACK -> RECOVERY
# stream authored in this benchmark module (mirroring src/harness/scenarios.py)
# and registered in a benchmark-local registry here, so the harness registry
# and its existing tests are untouched.
# ---------------------------------------------------------------------------

_MAV_DIALECT = _mav_common.MAVLink(None)
_MAV_PARAM_TYPE_REAL32 = 6


def _mav_param_value(param_name: str, value: float) -> object:
    """PARAM_VALUE for the canonical pipeline (srcSystem 1, param 0/3)."""
    msg = _MAV_DIALECT.param_value_encode(
        param_name.encode("ascii"), float(value), _MAV_PARAM_TYPE_REAL32, 3, 0)
    msg._header.srcSystem = 1
    msg._header.srcComponent = 1
    return msg


class ImpossibleVelocity(ActiveScenario):
    """ACT-J01: claimed 28 m/s while parked -> R002 (Path A velocity).

    Margin reasoning: position stays parked, so the position-derived R009
    sub-checks (they need position_speed >= 5) stay quiet; 28 m/s is below the
    R009 velocity-magnitude threshold (30) while clearing R002's 25 m/s.
    """
    attack_id = "ACT-J01"
    attack_rule_ids = ("R002",)
    attack_category = "NAVIGATION"
    source_type = "deterministic-synthetic"
    scenario_name = "Impossible velocity claim (R002)"

    def attack_steps(self, k, t):
        d = self.drone
        d.vx, d.vy, d.vz = 28.0, 0.0, 0.0   # position stays parked
        return [HarnessStep(t, d.gps(), is_attack=True,
                            attack_id=self.attack_id)]


class ImpossibleClimbRate(ActiveScenario):
    """ACT-K01: claimed 12 m/s vertical while parked -> R003.

    Margin reasoning: total speed is only 12 m/s (below R002's 25 and R009's
    30), position is parked (no position-derived R009), so only the vertical
    R003 check (|vz| > 10) fires.
    """
    attack_id = "ACT-K01"
    attack_rule_ids = ("R003",)
    attack_category = "NAVIGATION"
    source_type = "deterministic-synthetic"
    scenario_name = "Impossible climb-rate claim (R003)"

    def attack_steps(self, k, t):
        d = self.drone
        d.vx, d.vy, d.vz = 0.0, 0.0, 12.0
        d.alt += 12.0 * self.cfg.sample_interval   # altitude follows the claim
        return [HarnessStep(t, d.gps(), is_attack=True,
                            attack_id=self.attack_id)]


class MessageFlood(ActiveScenario):
    """ACT-L01: 180 heartbeats across the attack window -> R005 (Path A).

    Sustained >100 msgs in a 1 s sliding window (30 heartbeats per 0.05 s tick
    over 6 ticks) with headroom so even real wall-clock pacing jitter cannot
    under-deliver the flood.
    """
    attack_id = "ACT-L01"
    attack_rule_ids = ("R005",)
    attack_category = "COMMUNICATION"
    source_type = "deterministic-synthetic"
    scenario_name = "Telemetry message flood (R005)"

    def attack_steps(self, k, t):
        return [HarnessStep(t, self.drone.heartbeat(),
                            is_attack=True, attack_id=self.attack_id)
                for _ in range(30)]


class TimestampRegression(ActiveScenario):
    """ACT-M01: source clock regresses (time_boot_ms 800 -> 200) -> R010.

    Canonical R010 regression injection: the GLOBAL_POSITION_INT that follows
    claims an EARLIER source timestamp than its predecessor, then the source
    clock resumes going forward so exactly one regression episode exists.
    """
    attack_id = "ACT-M01"
    attack_rule_ids = ("R010",)
    attack_category = "COMMUNICATION"
    source_type = "deterministic-synthetic"
    scenario_name = "Telemetry clock regression (R010)"

    def attack_steps(self, k, t):
        d = self.drone
        if k == 0:
            before = d.gps()
            before.time_boot_ms = 800
            regressed = d.gps()
            regressed.time_boot_ms = 200
            return [HarnessStep(t, before, is_attack=True,
                                attack_id=self.attack_id),
                    HarnessStep(t, regressed, is_attack=True,
                                attack_id=self.attack_id)]
        msg = d.gps()
        msg.time_boot_ms = 200 + k * 100   # clock resumes forward
        return [HarnessStep(t, msg, is_attack=True,
                            attack_id=self.attack_id)]


class SensorRangeViolation(ActiveScenario):
    """ACT-N01: altitude jumps to 10100 m (> 10000) -> R011 (NAVIGATION).

    Altitude-only violation: no lateral movement, no position jump.
    Parked position with zero claimed velocity keeps R001/R002/R003/R009 quiet;
    the R011 L0 sanity check (features['alt'] > max_altitude) fires on the
    altitude alone.
    """
    attack_id = "ACT-N01"
    attack_rule_ids = ("R011",)
    attack_category = "NAVIGATION"
    source_type = "deterministic-synthetic"
    scenario_name = "Sensor-range altitude violation (R011)"

    def attack_steps(self, k, t):
        d = self.drone
        # Altitude-only violation every step: no lateral movement, no position jump
        d.alt = 10100.0
        d.vx, d.vy, d.vz = 0.0, 0.0, 0.0
        return [HarnessStep(t, d.gps(), is_attack=True,
                            attack_id=self.attack_id)]


class CriticalParameterChange(ActiveScenario):
    """ACT-O01: FENCE_ENABLE 1.0 -> 0.0 -> R014.

    The baseline PARAM_VALUE is streamed up front (R014 records its first
    sighting as the baseline); a later, different value for a CRITICAL_PARAM
    triggers the integrity check. FENCE_ENABLE is never a circuit breaker.
    """
    attack_id = "ACT-O01"
    attack_rule_ids = ("R014",)
    attack_category = "COMMAND"
    source_type = "deterministic-synthetic"
    scenario_name = "Critical parameter change (R014)"

    def pre_steps(self):
        return [HarnessStep(0.0, _mav_param_value("FENCE_ENABLE", 1.0))]

    def attack_steps(self, k, t):
        if k == 0:
            return [HarnessStep(t, _mav_param_value("FENCE_ENABLE", 0.0),
                                is_attack=True, attack_id=self.attack_id)]
        return [HarnessStep(t, self.drone.heartbeat(),
                            is_attack=True, attack_id=self.attack_id)]


#: Canonical deterministic scenario registry (Step 10B). Kept benchmark-local:
#: these are NOT added to the harness registry, so the harness suite (which
#: iterates and runs every registered scenario live) is unaffected.
DETERMINISTIC_ATTACK_SCENARIOS = {
    "ACT-J01": ImpossibleVelocity,
    "ACT-K01": ImpossibleClimbRate,
    "ACT-L01": MessageFlood,
    "ACT-M01": TimestampRegression,
    "ACT-N01": SensorRangeViolation,
    "ACT-O01": CriticalParameterChange,
}

#: Authoritative ATTACK_CATEGORY_BY_ID registry (Step 10C consolidation).
#: Single source of all 15 attack scenario IDs: ACT-A01 through ACT-O01.
#: Used by the benchmark runner for metadata in JSONL records.
ATTACK_CATEGORY_BY_ID = {
    "ACT-A01": "NAVIGATION", "ACT-B01": "NAVIGATION",
    "ACT-C01": "COMMAND", "ACT-D01": "COMMUNICATION",
    "ACT-E01": "TELEMETRY", "ACT-F01": "COMMAND",
    "ACT-G01": "COMMUNICATION", "ACT-H01": "MISSION",
    "ACT-I01": "NAVIGATION",
    "ACT-J01": "NAVIGATION", "ACT-K01": "NAVIGATION",
    "ACT-L01": "COMMUNICATION", "ACT-M01": "COMMUNICATION",
    "ACT-N01": "NAVIGATION", "ACT-O01": "COMMAND",
}

#: Per-scenario baseline/attack tuning (id, overrides). Defaults are fine for
#: every scenario today; the map stays for future window sizing.
DETERMINISTIC_SCENARIO_TUNING: Dict[str, dict] = {
    "ACT-M01": dict(attack_s=0.4),
    "ACT-N01": dict(attack_s=0.4),
}


def build_step10b_scenario(scenario_id: str, **cfg_overrides) -> ActiveScenario:
    """Build a canonical Step 10B attack scenario (benchmark-local registry)."""
    tuning = dict(DETERMINISTIC_SCENARIO_TUNING.get(scenario_id, {}))
    tuning.update(cfg_overrides)
    base = dict(idle="deterministic-synthetic")
    base.update(tuning)
    cfg = ActiveScenarioConfig(scenario_id=scenario_id, **base)
    return DETERMINISTIC_ATTACK_SCENARIOS[scenario_id](cfg)


def step10b_scenario_catalog() -> List[dict]:
    """Machine-readable catalog of the Step 10B deterministic scenarios."""
    rows = []
    for scenario_id, cls in sorted(DETERMINISTIC_ATTACK_SCENARIOS.items()):
        rows.append({
            "scenario_id": scenario_id,
            "scenario_name": cls.scenario_name,
            "source_type": cls.source_type,
            "attack_category": cls.attack_category,
            "expected_rule_ids": tuple(cls.attack_rule_ids),
        })
    return rows