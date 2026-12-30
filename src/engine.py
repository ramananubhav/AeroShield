"""
AERO-SHIELD IDS Engine
Main detection engine that orchestrates all components.
"""

import time
import logging
from typing import List, Optional, Callable, Dict

from src.models import UAVEvent, UAVState, SecurityAlert, DetectionResult
from src.config import config
from src.features.extractor import Normalizer, FeatureExtractor
from src.detection.specs import DETECTOR_VERSION, DetectorEvaluation, EventTiming
from src.detectors.level0.sanity import SanityDetector
from src.detectors.level1.communication import CommunicationDetector
from src.detectors.level2.cyber_physical import CyberPhysicalDetector
from src.detectors.level3.mission import MissionDetector
from src.fusion.risk_fusion import RiskFusionEngine
from src.alerting.alert_generator import AlertGenerator, ForensicCapture

logger = logging.getLogger(__name__)


class IDSEngine:
    """Main IDS Engine that orchestrates all detection components."""
    
    def __init__(self, custom_config: dict = None):
        self.cfg = custom_config or config.detection
        
        # Initialize components
        self.normalizer = Normalizer()
        self.feature_extractor = FeatureExtractor()
        
        # Initialize detectors
        self.level0 = SanityDetector(self.cfg.get("level0", {}))
        self.level1 = CommunicationDetector(self.cfg.get("level1", {}))
        self.level2 = CyberPhysicalDetector(self.cfg.get("level2", {}))
        self.level3 = MissionDetector(self.cfg.get("level3", {}))
        
        # Initialize fusion and alerting
        self.fusion = RiskFusionEngine(config.fusion)
        self.alert_generator = AlertGenerator(
            log_file=config.alerting.get("log_file", "runs/alerts.jsonl"),
            evidence_dir=config.alerting.get("evidence_dir", "runs/evidence"),
        )
        self.forensic = ForensicCapture()
        
        # State
        self.is_running = False
        self.event_count = 0
        self.alert_count = 0
        self.detection_count = 0
        
        # Alert throttling
        self.last_alert_time = 0.0
        self.alert_cooldown = 0.05  # Minimum seconds between alerts per rule (50ms)
        self.burst_cooldown = 2.0  # Same-rule burst suppression window
        self.last_alert_rule = ""
        self.throttle_disabled = False  # Set True by benchmark to process every event
        self.alert_suppression: dict = {}  # rule_id -> last_alert_time
        
        # Callbacks
        self.on_alert: Optional[Callable[[SecurityAlert], None]] = None
        self.on_detection: Optional[Callable[[DetectionResult], None]] = None
        self.on_evaluation: Optional[Callable[[DetectorEvaluation], None]] = None

        # Runtime wrapper metadata (side-carry only; frozen models untouched)
        self.detector_version = DETECTOR_VERSION
        self.last_evaluations: List[DetectorEvaluation] = []
        self.event_timings: Dict[str, EventTiming] = {}
        self.max_timing_cache = 5000
        self.last_timing: Optional[EventTiming] = None
        # Observational only: when False the pipeline still produces identical
        # detections/alerts but records no timing metadata. Used to measure the
        # instrumentation overhead itself.
        self.timing_enabled = True
        # Populated by the Step 7 replay path (side/runtime metadata).
        self.replay_meta = None
    
    def process_event(self, event: UAVEvent) -> List[SecurityAlert]:
        """Process a single event through the IDS pipeline."""
        self.event_count += 1
        timing_on = self.timing_enabled
        ts_receive = time.time()
        if timing_on:
            t_start = time.perf_counter_ns()

        # Normalize event and update state
        event, state = self.normalizer.normalize(event)
        if timing_on:
            t_normalize = time.perf_counter_ns()

        # Run all detectors; wrap each result in a DetectorEvaluation without
        # altering detection semantics (results stay DetectionResult for
        # fusion/alerting; the wrapper carries side metadata only). Each
        # detector's own measured window (perf_counter_ns) is its real time,
        # never a cumulative sum.
        detections = []
        evaluations = []
        detector_names = ("level0", "level1", "level2", "level3")
        detector_times_ns: Dict[str, int] = {}
        for name, detector in zip(detector_names,
                                  (self.level0, self.level1, self.level2, self.level3)):
            if timing_on:
                dt0 = time.perf_counter_ns()
            results = detector.check(event, state)
            if timing_on:
                dt1 = time.perf_counter_ns()
                detector_times_ns[name] = dt1 - dt0
            elapsed_ns = detector_times_ns.get(name, 0)
            for d in results:
                detections.append(d)
                evaluation = DetectorEvaluation.from_result(
                    d,
                    processing_time_ms=elapsed_ns / 1_000_000.0,
                    processing_time_ns=elapsed_ns,
                    detector_version=self.detector_version,
                )
                evaluation.supporting_features = self._supporting_features(event, state)
                evaluations.append(evaluation)

        self.detection_count += len(detections)
        self.last_evaluations = evaluations

        # Notify evaluation callback (wrapper) - additive, does not replace the
        # raw DetectionResult callback.
        if self.on_evaluation:
            for ev in evaluations:
                self.on_evaluation(ev)

        # Notify detection callback
        if self.on_detection:
            for d in detections:
                self.on_detection(d)

        if timing_on:
            t_detect = time.perf_counter_ns()

        # Fuse detections
        risk_score, risk_level = self.fusion.fuse(detections, event.timestamp)
        ts_process = time.time()
        if timing_on:
            t_fusion = time.perf_counter_ns()
        
        # Generate alerts if warranted (with throttling)
        alerts = []
        if self.fusion.should_alert() and detections:
            now = time.time()

            # Consolidate: best detection per rule so each rule surfaces its own alert
            best_by_rule = {}
            for d in detections:
                cur = best_by_rule.get(d.rule_id)
                if cur is None or d.confidence > cur.confidence:
                    best_by_rule[d.rule_id] = d

            flight_phase = self.level3.get_flight_phase()
            for rule_detection in best_by_rule.values():
                # Per-rule burst suppression (dedupe repeated detections of the
                # same rule; rule presence is what matters for triage)
                last_for_rule = self.alert_suppression.get(rule_detection.rule_id, 0)
                cooldown = max(self.alert_cooldown, self.burst_cooldown)
                if now - last_for_rule < cooldown:
                    continue

                alert = self.fusion.create_alert([rule_detection], flight_phase)

                if alert:
                    # Measure wall-clock pipeline processing latency (ms)
                    alert.detection_latency_ms = (
                        round((time.perf_counter_ns() - t_start) / 1_000_000.0, 3)
                        if timing_on else 0.0
                    )

                    # Generate alert
                    alert = self.alert_generator.generate(alert)
                    alerts.append(alert)
                    self.alert_count += 1

                    # Update suppression
                    self.alert_suppression[rule_detection.rule_id] = now
                    self.last_alert_time = now

                    # Capture evidence
                    self.forensic.capture(event)

                    # Notify alert callback
                    if self.on_alert:
                        self.on_alert(alert)

        ts_alert = time.time() if alerts else 0.0

        if timing_on:
            t_end = time.perf_counter_ns()
            timing = EventTiming.for_event(event, ts_receive=ts_receive)
            timing.ts_process = ts_process
            timing.ts_alert = ts_alert
            timing.start_ns = t_start
            timing.normalize_done_ns = t_normalize
            timing.detect_done_ns = t_detect
            timing.fusion_done_ns = t_fusion
            # Alert stage: only when the event actually produced alerts.
            if alerts:
                timing.alert_done_ns = t_end
            timing.end_ns = t_end
            timing.detector_times_ns = dict(detector_times_ns)
            self._record_timing(timing)
            self.last_timing = timing
        else:
            self.last_timing = None

        return alerts
    
    def process_batch(self, events: List[UAVEvent]) -> List[SecurityAlert]:
        """Process a batch of events."""
        all_alerts = []
        for event in events:
            alerts = self.process_event(event)
            all_alerts.extend(alerts)
        return all_alerts
    
    def process_stream(self, event_generator):
        """Process events from a generator."""
        self.is_running = True
        for event in event_generator:
            if not self.is_running:
                break
            yield self.process_event(event)
    
    def stop(self):
        """Stop processing."""
        self.is_running = False
    
    def get_status(self) -> dict:
        """Get current IDS status."""
        return {
            "running": self.is_running,
            "event_count": self.event_count,
            "alert_count": self.alert_count,
            "detection_count": self.detection_count,
            "current_risk": self.fusion.current_risk,
            "risk_level": self.fusion._get_risk_level(self.fusion.current_risk),
            "flight_phase": self.level3.get_flight_phase(),
            "alert_summary": self.alert_generator.get_summary(),
        }
    
    def reset_vehicle_baselines(self):
        """Reset ephemeral vehicle stream/clock/phase baselines on simulator reset or reboot.

        Preserves counters, alert history, and forensic capture; clears per-rule
        burst suppression so a post-reboot attack is not masked.
        """
        self.normalizer.reset()
        self.feature_extractor.reset()
        self.level0.reset()
        self.level1.reset_stream_baseline()
        self.level2.reset()
        self.level3.reset()
        self.alert_suppression.clear()

    def reset(self):
        """Reset IDS state."""
        self.event_count = 0
        self.alert_count = 0
        self.detection_count = 0
        self.normalizer.reset()
        self.feature_extractor.reset()
        self.level0.reset()
        self.level1.reset()
        self.level2.reset()
        self.level3.reset()
        self.fusion.reset()
        self.alert_generator.clear()
        self.forensic.clear()
        self.last_alert_time = 0.0
        self.alert_suppression.clear()
        self.last_evaluations = []
        self.event_timings.clear()
        self.last_timing = None

    def _record_timing(self, timing: EventTiming):
        """Store per-event timing in the bounded side-map."""
        if not timing.event_id:
            return
        if len(self.event_timings) >= self.max_timing_cache:
            self.event_timings.pop(next(iter(self.event_timings)))
        self.event_timings[timing.event_id] = timing

    @staticmethod
    def _supporting_features(event: UAVEvent, state: UAVState) -> dict:
        """Compact scalar snapshot of the event + state that produced a result."""
        return {
            "event_type": event.event_type,
            "source": event.source,
            "message_type": event.message_type,
            "flight_mode": state.flight_mode,
            "armed": state.armed,
            "message_count": state.message_count,
            "last_position_time": state.last_position_time,
            "last_velocity_time": state.last_velocity_time,
            "last_attitude_time": state.last_attitude_time,
            "last_gps_time": state.last_gps_time,
            "last_battery_time": state.last_battery_time,
            "last_message_time": state.last_message_time,
        }
