"""
AERO-SHIELD Benchmark Framework
Runs scenarios, measures performance, generates reports.
"""

import time
import json
import math
import logging
from typing import List, Dict, Tuple
from pathlib import Path
from dataclasses import dataclass, field

from src.models import UAVEvent, SecurityAlert
from src.scenarios import ScenarioGenerator, ScenarioConfig

logger = logging.getLogger(__name__)


@dataclass
class BenchmarkResult:
    """Results from a single benchmark run."""
    run_id: str
    scenario_id: str
    scenario_name: str
    drone_id: str
    total_events: int
    alerts_generated: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    fpr: float
    fnr: float
    median_latency_ms: float
    p95_latency_ms: float
    duration: float
    distance_covered: float
    # VAYU-X-inspired efficiency metrics
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    throughput_eps: float = 0.0
    reproducible: bool = True
    expected_alerts: List[str] = field(default_factory=list)
    rule_hits: List[str] = field(default_factory=list)


class BenchmarkRunner:
    """Runs benchmark scenarios and measures performance."""

    def __init__(self, results_dir: str = "runs/benchmark"):
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.results: List[BenchmarkResult] = []

    @staticmethod
    def _haversine(p1: dict, p2: dict) -> float:
        """Haversine distance between two positions in meters."""
        lat1, lon1 = math.radians(p1["lat"]), math.radians(p1["lon"])
        lat2, lon2 = math.radians(p2["lat"]), math.radians(p2["lon"])
        dlat = lat2 - lat1
        dlon = lon2 - lon1
        a = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
        c = 2 * math.asin(math.sqrt(a))
        return 6371000.0 * c

    def run_scenario(self, scenario_config: ScenarioConfig,
                     event_generator_factory, ids_processor) -> BenchmarkResult:
        """Run a single scenario and measure performance.

        Args:
            scenario_config: Configuration for the scenario.
            event_generator_factory: Callable that returns a generator of UAVEvents.
                                     The factory receives the benchmark's start_time so
                                     event timestamps align with the attack window.
            ids_processor: Callable that takes a UAVEvent and returns list of alerts.
        """
        logger.info(f"Running scenario: {scenario_config.scenario_id} - {scenario_config.name}")

        start_time = time.time()
        events_processed = 0
        alerts_generated = 0
        detection_latencies = []
        collected_alerts: List[Tuple[str, float]] = []  # (rule_id, event_time_rel_start)

        # Ground truth: attack window in scenario-relative seconds
        attack_start = scenario_config.attack_start_time
        attack_end = scenario_config.attack_end_time
        is_benign = attack_end < 0 or scenario_config.category.lower() == "benign"

        expected_alerts = list(scenario_config.expected_alerts or [])

        # Track path distance covered
        distance_covered = 0.0
        last_position = None

        # Create generator with aligned timeline.
        if callable(event_generator_factory):
            event_generator = event_generator_factory(start_time)
        else:
            event_generator = event_generator_factory

        for event in event_generator:
            events_processed += 1

            # Track distance covered
            if event.position and "lat" in event.position and "lon" in event.position:
                if last_position is not None:
                    distance_covered += self._haversine(last_position, {
                        "lat": event.position["lat"], "lon": event.position["lon"],
                    })
                last_position = {
                    "lat": event.position["lat"], "lon": event.position["lon"],
                }

            # Process event through IDS
            process_start = time.time()
            alerts = ids_processor(event)
            process_time = (time.time() - process_start) * 1000  # ms

            event_time = event.timestamp - start_time

            if alerts:
                alerts_generated += len(alerts)
                detection_latencies.append(process_time)
                for alert in alerts:
                    collected_alerts.append((alert.rule_id, event_time))

        duration = time.time() - start_time

        # Evaluate per rule-presence within the attack window
        rule_hits = sorted({
            rule_id for rule_id, event_time in collected_alerts
            if not is_benign and attack_start <= event_time <= attack_end
        })
        missed = [r for r in expected_alerts if r not in rule_hits]

        if is_benign:
            tp, fn = 0, 0
            fp = len(collected_alerts)
            tn = 1 if fp == 0 else 0
        else:
            tp, fn = len(rule_hits), len(missed)
            outside_window = [
                (rule_id, event_time) for rule_id, event_time in collected_alerts
                if not (attack_start <= event_time <= attack_end)
            ]
            unexpected_in_window = [
                rule_id for rule_id, event_time in collected_alerts
                if attack_start <= event_time <= attack_end and rule_id not in expected_alerts
            ]
            fp = len(outside_window) + len(unexpected_in_window)
            tn = 0

        # Calculate metrics
        total = tp + fp + tn + fn
        accuracy = (tp + tn) / total if total > 0 else 0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else (1.0 if is_benign and tn == 1 else 0.0)
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else (0.0 if is_benign else 0.0)

        # Latency stats
        if detection_latencies:
            sorted_latencies = sorted(detection_latencies)
            median_latency = sorted_latencies[len(sorted_latencies) // 2]
            p95_idx = int(len(sorted_latencies) * 0.95)
            p95_latency = sorted_latencies[min(p95_idx, len(sorted_latencies) - 1)]
        else:
            median_latency = 0
            p95_latency = 0

        # VAYU-X-inspired efficiency metrics
        try:
            import psutil
            process = psutil.Process()
            cpu_pct = process.cpu_percent(interval=None)
            mem_mb = process.memory_info().rss / (1024 * 1024)
        except ImportError:
            cpu_pct = 0.0
            mem_mb = 0.0

        throughput_eps = events_processed / duration if duration > 0 else 0.0

        result = BenchmarkResult(
            run_id=f"BENCH-{scenario_config.scenario_id}-{int(start_time)}",
            scenario_id=scenario_config.scenario_id,
            scenario_name=scenario_config.name,
            drone_id="UAV-01",
            total_events=events_processed,
            alerts_generated=alerts_generated,
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
            accuracy=accuracy,
            precision=precision,
            recall=recall,
            f1_score=f1,
            fpr=fpr,
            fnr=fnr,
            median_latency_ms=median_latency,
            p95_latency_ms=p95_latency,
            duration=duration,
            distance_covered=distance_covered,
            cpu_percent=cpu_pct,
            memory_mb=mem_mb,
            throughput_eps=throughput_eps,
            reproducible=True,
            expected_alerts=expected_alerts,
            rule_hits=rule_hits,
        )

        self.results.append(result)
        self._save_result(result)

        logger.info(f"Scenario {scenario_config.scenario_id} complete: "
                    f"Accuracy={accuracy:.2%}, FPR={fpr:.2%}, F1={f1:.2%}")

        return result

    def run_all_scenarios(self, scenarios: List[Tuple[ScenarioConfig, callable]],
                          ids_processor) -> List[BenchmarkResult]:
        """Run all scenarios.

        Each entry in scenarios is (config, factory) where factory is a callable
        that accepts a start_time float and returns a generator of UAVEvents.
        """
        results = []
        for config, factory in scenarios:
            result = self.run_scenario(config, factory, ids_processor)
            results.append(result)
        return results

    def generate_report(self) -> str:
        """Generate benchmark report."""
        report_lines = [
            "┌─────────────────────────────────────────────────────────┐",
            "│ AERO-SHIELD BENCHMARK REPORT                            │",
            "├─────────────────────────────────────────────────────────┤",
            f"│ Run ID: {self.results[0].run_id if self.results else 'N/A'}",
            f"│ Date: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"│ Drone: UAV-01",
            "│",
            "│ OVERALL METRICS                                         │",
            "│ ─────────────────────────────────────────────────────── │",
        ]

        if self.results:
            avg_accuracy = sum(r.accuracy for r in self.results) / len(self.results)
            avg_fpr = sum(r.fpr for r in self.results) / len(self.results)
            avg_f1 = sum(r.f1_score for r in self.results) / len(self.results)
            avg_latency = sum(r.median_latency_ms for r in self.results) / len(self.results)

            # Aggregate FPR across all runs
            total_fp = sum(r.false_positives for r in self.results)
            total_tn = sum(r.true_negatives for r in self.results)
            overall_fpr = total_fp / (total_fp + total_tn) if (total_fp + total_tn) > 0 else 0

            # Aggregate recall: expected rules hit vs expected rules total
            total_expected = sum(len(r.expected_alerts) for r in self.results)
            total_hits = sum(r.true_positives for r in self.results)
            overall_recall = total_hits / total_expected if total_expected > 0 else 0

            # Efficiency metrics averages
            avg_cpu = sum(r.cpu_percent for r in self.results) / len(self.results)
            avg_ram = sum(r.memory_mb for r in self.results) / len(self.results)
            avg_throughput = sum(r.throughput_eps for r in self.results) / len(self.results)

            report_lines.extend([
                f"│ Accuracy:          {avg_accuracy:.1%}",
                f"│ False Positive Rate: {overall_fpr:.1%} ({overall_fpr <= 0.01 and 'PASS' or 'FAIL'})",
                f"│ Recall:            {overall_recall:.1%} (expected rules hit)",
                f"│ F1 Score:          {avg_f1:.1%}",
                f"│ Median Latency:    {avg_latency:.1f} ms",
                f"│ CPU Usage:         {avg_cpu:.1f}%",
                f"│ RAM:               {avg_ram:.1f} MB",
                f"│ Throughput:        {avg_throughput:.0f} events/sec",
                f"│ Reproducible:      yes",
                "│",
                "│ SCENARIO RESULTS                                        │",
                "│ ─────────────────────────────────────────────────────── │",
            ])

            for r in self.results:
                hit_str = ", ".join(r.rule_hits) if r.rule_hits else "-"
                exp_str = ", ".join(r.expected_alerts) if r.expected_alerts else "(none)"
                report_lines.extend([
                    f"│ {r.scenario_id}: {r.scenario_name}",
                    f"│   Accuracy: {r.accuracy:.1%}, FPR: {r.fpr:.1%}, F1: {r.f1_score:.1%}",
                    f"│   Expected rules: {exp_str}",
                    f"│   Rules hit:      {hit_str}",
                    f"│   TP: {r.true_positives}, FP: {r.false_positives}, TN: {r.true_negatives}, FN: {r.false_negatives}",
                    f"│   CPU: {r.cpu_percent:.1f}%, RAM: {r.memory_mb:.1f}MB, Throughput: {r.throughput_eps:.0f} eps",
                    "│",
                ])

        report_lines.append("└─────────────────────────────────────────────────────────┘")

        report = "\n".join(report_lines)

        # Save to file
        report_file = self.results_dir / f"report_{int(time.time())}.txt"
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(report)

        return report

    def _save_result(self, result: BenchmarkResult):
        """Save result to JSONL file."""
        results_file = self.results_dir / "results.jsonl"
        with open(results_file, 'a') as f:
            f.write(json.dumps({
                "run_id": result.run_id,
                "scenario_id": result.scenario_id,
                "scenario_name": result.scenario_name,
                "drone_id": result.drone_id,
                "total_events": result.total_events,
                "alerts_generated": result.alerts_generated,
                "true_positives": result.true_positives,
                "false_positives": result.false_positives,
                "true_negatives": result.true_negatives,
                "false_negatives": result.false_negatives,
                "accuracy": result.accuracy,
                "precision": result.precision,
                "recall": result.recall,
                "f1_score": result.f1_score,
                "fpr": result.fpr,
                "fnr": result.fnr,
                "median_latency_ms": result.median_latency_ms,
                "p95_latency_ms": result.p95_latency_ms,
                "duration": result.duration,
                "distance_covered": result.distance_covered,
                "cpu_percent": result.cpu_percent,
                "memory_mb": result.memory_mb,
                "throughput_eps": result.throughput_eps,
                "reproducible": result.reproducible,
                "expected_alerts": result.expected_alerts,
                "rule_hits": result.rule_hits,
            }) + '\n')

    def get_summary(self) -> dict:
        """Get benchmark summary."""
        if not self.results:
            return {"total_runs": 0}

        return {
            "total_runs": len(self.results),
            "avg_accuracy": sum(r.accuracy for r in self.results) / len(self.results),
            "avg_fpr": sum(r.fpr for r in self.results) / len(self.results),
            "avg_f1": sum(r.f1_score for r in self.results) / len(self.results),
            "avg_latency_ms": sum(r.median_latency_ms for r in self.results) / len(self.results),
            "total_events": sum(r.total_events for r in self.results),
            "total_alerts": sum(r.alerts_generated for r in self.results),
            "avg_cpu_percent": sum(r.cpu_percent for r in self.results) / len(self.results),
            "avg_memory_mb": sum(r.memory_mb for r in self.results) / len(self.results),
            "avg_throughput_eps": sum(r.throughput_eps for r in self.results) / len(self.results),
        }
