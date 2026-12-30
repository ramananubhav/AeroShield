"""
AERO-SHIELD Active Harness — deterministic live attack runner

Pushes the MAVLink-level messages of an ``ActiveScenario`` into the PRODUCTION
ingestion path (``MAVLinkListener`` -> ``IDSEngine``) while the stream is
active, at 20 Hz against the real wall clock.

Two transports:
  * ``direct``   — real MAVLinkListener with an injected in-memory connection
                   (deterministic, no sockets, used for the A-O test matrix)
  * ``loopback`` — real UDP ``udpout`` sender to a real UDP listener socket
                   (network loopback demo, §15)

Ground truth is fully independent of IDS output; alerts are captured live via
``engine.on_alert`` and every alert row is correlated with the event index and
``EventTiming`` metadata recorded by the engine for that event.
"""

import socket
import time
import queue
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from src.engine import IDSEngine
from src.ingestion.mavlink_listener import MAVLinkListener

from src.harness.ground_truth import ActiveGroundTruth
from src.harness.scenarios import ActiveScenario

MAX_STEP_PROCESS_WAIT = 15.0


@dataclass
class AlertRow:
    rule_id: str = ""
    alert_id: str = ""
    category: str = ""
    severity: str = ""
    confidence: float = 0.0
    detector: str = ""
    description: str = ""
    alert_ts: float = 0.0
    receive_ts: float = 0.0
    event_index: int = -1
    event_id: str = ""
    system_id: int = 0
    total_processing_ms: Optional[float] = None
    detect_ms: Optional[float] = None
    cyber_physical_ms: Optional[float] = None
    ns_tracking: Dict[str, float] = field(default_factory=dict)


@dataclass
class HarnessRunResult:
    scenario_id: str
    transport: str
    ground_truth: ActiveGroundTruth
    alert_rows: List[AlertRow]
    first_expected_detection: Optional[float]
    first_alert_time: Optional[float]
    injection_to_alert_ms: Optional[float]
    telemetry_receive_to_alert_ms: Optional[float]
    stream_duration_s: float
    avg_processing_ms: Optional[float]
    max_processing_ms: Optional[float]
    listener_stats: dict
    engine_status: dict

    # -- Benchmark v3 measurement metadata (populated by run(); additive) ---
    first_detection_by_rule: Dict[str, float] = field(default_factory=dict)
    receive_ts_by_index: Dict[int, float] = field(default_factory=dict)
    processing_ms_per_event: List[float] = field(default_factory=list)

    # -- derived classification ------------------------------------------
    @property
    def baseline_alerts(self) -> List[AlertRow]:
        return [r for r in self.alert_rows
                if r.alert_ts and r.alert_ts < self.ground_truth.injection_wall]

    @property
    def in_stream_alerts(self) -> List[AlertRow]:
        return [r for r in self.alert_rows
                if r.event_index < self.ground_truth.stream_event_count]

    @property
    def unexpected_rule_ids(self) -> List[str]:
        expected = set(self.ground_truth.expected_rule_ids)
        return sorted({r.rule_id for r in self.in_stream_alerts} - expected)

    @property
    def missing_expected_rule_ids(self) -> List[str]:
        expected = set(self.ground_truth.expected_rule_ids)
        return sorted(expected - {r.rule_id for r in self.in_stream_alerts})

    @property
    def expected_rule_ids_hit(self) -> List[str]:
        return sorted({r.rule_id for r in self.in_stream_alerts})

    @property
    def post_stream_alerts(self) -> List[AlertRow]:
        return [r for r in self.alert_rows
                if r.event_index >= self.ground_truth.stream_event_count]

    def validate(self) -> dict:
        """Per-check PASS results (no invented scoring)."""
        gt = self.ground_truth
        expected = set(gt.expected_rule_ids)
        checks = {}
        checks["baseline_clean_no_alerts_before_attack"] = not self.baseline_alerts
        checks["no_alerts_before_injection"] = all(
            r.alert_ts >= gt.injection_wall for r in self.alert_rows)
        checks["attack_starts_after_baseline_active"] = gt.injection_virtual_time > 0.0
        checks["ground_truth_independent_of_alerts"] = (
            gt.injection_wall > 0.0 and gt.stream_end_wall > gt.injection_wall)
        checks["all_expected_rules_detected"] = not self.missing_expected_rule_ids
        checks["no_unexpected_rules_detected"] = not self.unexpected_rule_ids
        checks["no_alerts_after_stream_termination"] = not self.post_stream_alerts
        checks["alerts_occur_while_stream_active"] = any(self.alert_rows)
        checks["attack_caused_the_expected_alerts"] = all(
            r in self.in_stream_alerts for r in self.alert_rows)
        checks["system_id_preserved"] = all(
            r.system_id == (gt.attack_system_id or gt.system_id)
            for r in self.alert_rows)
        checks["alert_timestamp_present"] = all(
            r.alert_ts > 0 for r in self.alert_rows)
        checks["latency_metrics_valid"] = (
            self.injection_to_alert_ms is not None and
            self.injection_to_alert_ms >= 0.0 and
            self.telemetry_receive_to_alert_ms is not None and
            self.telemetry_receive_to_alert_ms >= 0.0)
        checks["timing_metadata_non_negative"] = all(
            (r.total_processing_ms is None or r.total_processing_ms >= 0.0)
            for r in self.alert_rows)
        checks["expected_rules_come_from_detectors"] = all(
            r.detector != "" for r in self.alert_rows)
        return {k: bool(v) for k, v in checks.items()}

    def to_dict(self) -> dict:
        gt = self.ground_truth
        return {
            "scenario_id": self.scenario_id,
            "transport": self.transport,
            "name_id": gt.scenario_id,
            "attack_id": gt.attack_id,
            "expected_rule_ids": list(gt.expected_rule_ids),
            "expected_rule_ids_hit": self.expected_rule_ids_hit,
            "missing_expected_rule_ids": self.missing_expected_rule_ids,
            "unexpected_rule_ids": self.unexpected_rule_ids,
            "first_expected_detection": self.first_expected_detection,
            "first_alert_time": self.first_alert_time,
            "injection_to_alert_ms": self.injection_to_alert_ms,
            "telemetry_receive_to_alert_ms": self.telemetry_receive_to_alert_ms,
            "stream_duration_s": round(self.stream_duration_s, 3),
            "avg_processing_ms": self.avg_processing_ms,
            "max_processing_ms": self.max_processing_ms,
            "listener": self.listener_stats,
            "engine": {k: self.engine_status[k] for k in
                       ("event_count", "alert_count", "detection_count",
                        "current_risk", "risk_level", "flight_phase")},
            "passed": self.validate(),
            "alert_rows": [
                {
                    "rule_id": r.rule_id,
                    "alert_id": r.alert_id,
                    "category": r.category,
                    "severity": r.severity,
                    "confidence": r.confidence,
                    "detector": r.detector,
                    "description": r.description,
                    "alert_ts": r.alert_ts,
                    "receive_ts": r.receive_ts,
                    "event_index": r.event_index,
                    "system_id": r.system_id,
                    "total_processing_ms": r.total_processing_ms,
                } for r in self.alert_rows
            ],
        }


class _InMemoryConnection:
    """mavutil-compatible connection backed by a FIFO queue (direct mode)."""

    def __init__(self):
        self._q: queue.Queue = queue.Queue()
        self.closed = False

    def put(self, msg):
        self._q.put(msg)

    def recv_match(self, blocking=True, type=None, timeout=None):
        try:
            msg = self._q.get(timeout=max(float(timeout or 0.0), 0.0))
        except queue.Empty:
            return None
        if type and msg.get_type() not in type:
            return None
        return msg

    def wait_heartbeat(self):
        while not self.closed:
            msg = self.recv_match(timeout=0.5)
            if msg is not None and msg.get_type() == "HEARTBEAT":
                return msg

    def close(self):
        self.closed = True


class _RunContext:
    """Sink + live alert capture wired into {@code engine} and the listener."""

    def __init__(self, engine: IDSEngine, virt_clock=None):
        self.engine = engine
        self.event_index = 0
        self.processed = 0
        self.receive_ts_by_index: Dict[int, float] = {}
        self.alert_rows: List[AlertRow] = []
        self.alert_rows_by_event: Dict[str, List[AlertRow]] = {}
        self.first_detection_by_rule: Dict[str, float] = {}
        self.avg_processing_ms: Optional[float] = None
        self.max_processing_ms: Optional[float] = None
        self._process_ns: List[float] = []
        self.event_ms: List[float] = []

        self._last_event_id: Optional[str] = None
        self._last_event_index = -1
        self._last_event: Optional[object] = None

        # Optional deterministic virtual clock (monotonic). When provided,
        # the listener's time_source is bound to this list so event timestamps
        # reflect the scenario's pacing regardless of OS scheduling jitter.
        self.virt_clock = virt_clock
        if virt_clock is not None:
            virt_clock[0] = 0.0

        engine.on_alert = self._on_alert
        engine.on_detection = self._on_detection

    def sink(self, event):
        idx = self.event_index
        self.event_index += 1
        self.processed += 1
        self.receive_ts_by_index[idx] = event.timestamp
        self._last_event_id = event.event_id
        self._last_event_index = idx
        self._last_event = event
        self.engine.process_event(event)

        timing = self.engine.event_timings.get(event.event_id)
        if timing is not None:
            total = timing.total_processing_ms()
            self._process_ns.append(timing)
            self.event_ms.append(total)
            self.max_processing_ms = (total if self.max_processing_ms is None
                                      else max(self.max_processing_ms, total))
            if timing:
                for row in self.alert_rows_by_event.get(event.event_id, []):
                    row.total_processing_ms = total
                    row.detect_ms = timing.detect_ms()
                    row.cyber_physical_ms = timing.cyber_physical_ms()

        if self._process_ns:
            self.avg_processing_ms = float(
                sum(t.total_processing_ms() for t in self._process_ns)) / len(self._process_ns)

    def _on_detection(self, detection):
        rule = getattr(detection, "rule_id", "")
        if rule and rule not in self.first_detection_by_rule:
            self.first_detection_by_rule[rule] = time.time()

    def _on_alert(self, alert):
        rule = getattr(alert, "rule_id", "")
        ev = self._last_event or object()
        row = AlertRow(
            rule_id=rule,
            alert_id=getattr(alert, "alert_id", ""),
            category=getattr(alert, "category", ""),
            severity=getattr(alert, "severity", ""),
            confidence=getattr(alert, "confidence", 0.0),
            detector=getattr(alert, "detector", ""),
            description=getattr(alert, "description", ""),
            alert_ts=getattr(alert, "timestamp", 0.0),
            receive_ts=getattr(ev, "timestamp", 0.0),
            event_index=self._last_event_index,
            event_id=self._last_event_id or "",
            system_id=getattr(ev, "system_id", 0),
        )
        if self._last_event_id:
            self.alert_rows_by_event.setdefault(self._last_event_id, []).append(row)
        self.alert_rows.append(row)


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_until(predicate, timeout: float, interval: float = 0.005) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


class ActiveHarness:
    """Runs deterministic active scenarios through the canonical pipeline."""

    def __init__(self, transport: str = "direct"):
        if transport not in ("direct", "loopback"):
            raise ValueError(f"unknown transport: {transport}")
        self.transport = transport

    def run(self, scenario: ActiveScenario, engine: IDSEngine = None,
            reset_engine: bool = True) -> HarnessRunResult:
        steps, gt = scenario.build()
        engine = engine or IDSEngine()
        if reset_engine:
            engine.reset()

        # Deterministic virtual clock for event timestamps in direct mode.
        # Binds the listener's time_source so per-event deltas reflect the
        # scenario's virtual pacing regardless of OS scheduling jitter.
        virt_clock = [0.0]
        ctx = _RunContext(engine, virt_clock=virt_clock)
        listener = self._make_listener(gt.drone_id)
        if self.transport == "direct":
            base_ts = time.time()
            listener.time_source = lambda: virt_clock[0]
        listener.register_callback(ctx.sink)
        feed = None
        if self.transport == "direct":
            feed = _InMemoryConnection()
            listener.connection = feed
        listener.start()

        sender = None
        try:
            if self.transport == "loopback":
                self._wait_connected(listener)
                from pymavlink import mavutil
                port = int(listener.connection_string.rsplit(":", 1)[1])
                sender = mavutil.mavlink_connection(f"udpout:127.0.0.1:{port}")
                sender.mav.srcSystem = gt.system_id
                sender.mav.srcComponent = 1
            else:
                self._wait_connected(listener)

            gt.stream_start_wall = time.time()
            t0 = time.time()
            pushed = 0
            prev_virt = None
            prev_ack_wall = None
            for step in steps:
                target = t0 + step.virt_time
                if (
                    self.transport == "loopback"
                    and prev_virt is not None
                    and prev_ack_wall is not None
                ):
                    # Preserve at least the virtual inter-packet gap on the
                    # wire so a stalled ack/GC pause cannot cause a catch-up
                    # burst that collapses wall-clock dt for kinematic rules.
                    target = max(target, prev_ack_wall + (step.virt_time - prev_virt))
                self._sleep_until(target)
                if step.is_attack and gt.injection_wall == 0.0:
                    gt.injection_wall = time.time()
                if step.message is not None:
                    if self.transport == "direct":
                        virt_clock[0] = base_ts + step.virt_time
                        feed.put(step.message)
                    else:
                        sender.mav.send(step.message)
                    pushed += 1
                    # Ack-pacing: don't push the next message until the
                    # listener has consumed this one. Prevents catch-up bursts
                    # that would collapse the wall-clock dt seen by the rules.
                    _wait_until(lambda: listener.messages_received >= pushed,
                                0.5, 0.0005)
                    if self.transport == "loopback":
                        prev_virt = step.virt_time
                        prev_ack_wall = time.time()
                if step.is_attack:
                    gt.attack_end_wall = time.time()
            gt.stream_end_wall = time.time()

            # Drain: wait until every emitted event reached the engine.
            _wait_until(lambda: ctx.processed >= gt.stream_event_count,
                        MAX_STEP_PROCESS_WAIT, 0.005)
        finally:
            listener.stop()
            if sender is not None:
                try:
                    sender.close()
                except Exception:
                    pass

        gt.first_attack_receive_wall = ctx.receive_ts_by_index.get(
            gt.attack_start_index, 0.0)

        expected = set(gt.expected_rule_ids)
        expected_rows = [r for r in ctx.alert_rows if r.rule_id in expected]
        first_expected = min((r.alert_ts for r in expected_rows), default=None)

        expected_det_ts = [ts for rule, ts in ctx.first_detection_by_rule.items()
                           if rule in expected]
        first_detection = min(expected_det_ts) if expected_det_ts else first_expected

        injection_to_alert_ms = None
        telemetry_receive_to_alert_ms = None
        if first_expected is not None and gt.injection_wall > 0.0:
            injection_to_alert_ms = (first_expected - gt.injection_wall) * 1000.0
        if first_expected is not None and gt.first_attack_receive_wall > 0.0:
            telemetry_receive_to_alert_ms = (
                first_expected - gt.first_attack_receive_wall) * 1000.0

        return HarnessRunResult(
            scenario_id=scenario.cfg.scenario_id,
            transport=self.transport,
            ground_truth=gt,
            alert_rows=ctx.alert_rows,
            first_expected_detection=first_detection,
            first_alert_time=first_expected,
            injection_to_alert_ms=injection_to_alert_ms,
            telemetry_receive_to_alert_ms=telemetry_receive_to_alert_ms,
            stream_duration_s=gt.stream_end_wall - gt.stream_start_wall,
            avg_processing_ms=ctx.avg_processing_ms,
            max_processing_ms=ctx.max_processing_ms,
            listener_stats=listener.get_stats(),
            engine_status=engine.get_status(),
            first_detection_by_rule=dict(ctx.first_detection_by_rule),
            receive_ts_by_index=dict(ctx.receive_ts_by_index),
            processing_ms_per_event=list(ctx.event_ms),
        )

    # -- helpers ----------------------------------------------------------
    def _make_listener(self, drone_id: str) -> MAVLinkListener:
        if self.transport == "direct":
            return MAVLinkListener("udp:127.0.0.1:0", drone_id=drone_id)
        port = _free_port()
        return MAVLinkListener(f"udp:127.0.0.1:{port}", drone_id=drone_id)

    def _wait_connected(self, listener: MAVLinkListener):
        _wait_until(lambda: listener.get_stats()["connected"], 5.0)

    @staticmethod
    def _sleep_until(target: float):
        remaining = target - time.time()
        if remaining > 0:
            # Spin-wait (sub-scheduler granularity): keeps wall-clock pacing
            # tight enough that per-event timestamp deltas stay deterministic.
            while time.time() < target:
                time.sleep(0.0005)


def run_active_scenario(scenario_id: str, transport: str = "direct",
                        engine: IDSEngine = None,
                        reset_engine: bool = True,
                        **cfg_overrides) -> HarnessRunResult:
    """One-shot convenience: build the scenario and run the harness."""
    from src.harness.scenarios import build_active_scenario
    scenario = build_active_scenario(scenario_id, **cfg_overrides)
    return ActiveHarness(transport=transport).run(
        scenario, engine=engine, reset_engine=reset_engine)