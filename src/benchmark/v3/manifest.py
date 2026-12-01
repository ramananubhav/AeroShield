"""
AERO-SHIELD Benchmark v3 — manifest / versioned run metadata

Bundles the protocol-wide metadata every v3 run record must carry, plus the
authoritative schema the machine-readable output must satisfy.
"""

import hashlib
import json
import time
from pathlib import Path
from typing import Dict, List, Optional

from src.detection.specs import RULE_SPECS

BENCHMARK_VERSION = "3.0.0"

_SPEC_REQUIRED_KEYS = (
    "rule_id", "name", "category", "severity",
    "thresholds", "base_confidence", "trigger_event_types",
)

#: Machine-readable schema (§16); every detection/benign record must include
#: these keys. Per-rule aggregation lives under the ``per_rule`` key.
RUN_RECORD_SCHEMA = (
    "benchmark_version",
    "run_id",
    "record_type",
    "timestamp",
    "software_revision",
    "configuration_revision",
    "scenario_id",
    "scenario_type",
    "attack_id",
    "expected_rule_ids",
    "actual_rule_ids",
    "source_type",
    "system_id",
    "attack_system_id",
    "stream_event_count",
    "stream_duration_s",
    "distance_m",
    "distance_valid_samples",
    "distance_missing_samples",
    "average_ground_speed_mps",
    "random_seed",
    "timing_mode",
    "benchmark_class",
    "tp",
    "tn",
    "fp",
    "fn",
    "precision",
    "recall",
    "f1",
    "false_positive_rate",
    "false_negative_rate",
    "attack_start_index",
    "attack_end_index",
    "first_detection_time",
    "first_alert_time",
    "t_attack",
    "t_receive",
    "t_detect",
    "t_alert",
    "injection_to_receive_ms",
    "receive_to_detection_ms",
    "receive_to_alert_ms",
    "injection_to_alert_ms",
    "official_detection_latency_ms",
    "attack_to_threshold_ms",
    "engine_processing_latency_ms",
    "events_emitted",
    "events_received",
    "events_processed",
    "events_dropped",
    "processing_avg_ms",
    "processing_median_ms",
    "processing_p95_ms",
    "processing_p99_ms",
    "processing_max_ms",
    "queue_size_max",
    "bytes_processed_peak",
    "cpu_seconds",
    "alert_count",
    "passed",
    "per_rule",
)

SOURCE_TYPES = frozenset({
    "deterministic-synthetic",   # in-memory scripted MAVLink stream (Step 8 harness)
    "active-mavlink-loopback",   # real UDP loopback on 127.0.0.1
    "recorded-real-drone",       # DHS .BIN / tlog replay
    "sitl",                      # ArduPilot SITL
    "live-real-drone",           # physical aircraft
})

TIMING_MODES = frozenset({"virtual-paced-wall-clock", "as-fast-as-possible"})

_SCENARIO_TUNING_SNAPSHOT = {
    "level0_max_position_speed": RULE_SPECS["R001"].thresholds.get("max_position_speed"),
    "level1_gap_threshold_s": RULE_SPECS["R012"].thresholds.get("gap_threshold_s"),
    "level2_baro_tolerance_m": RULE_SPECS["R009"].thresholds.get("baro_tolerance_m"),
    "level3_deviation_threshold_m": RULE_SPECS["R013"].thresholds.get("threshold_m"),
    "fusion_min_confidence": None,  # resolved from fusion module below
}
try:
    from src.fusion.risk_fusion import RiskFusionEngine
    _SCENARIO_TUNING_SNAPSHOT["fusion_min_confidence"] = getattr(
        RiskFusionEngine, "min_confidence", None)
except Exception:  # pragma: no cover - best effort
    pass


def _sha(path_bytes: bytes) -> str:
    return hashlib.sha256(path_bytes).hexdigest()


def src_root() -> Path:
    # src/benchmark/v3/manifest.py -> parents: [0]=v3 [1]=benchmark
    # [2]=src [3]=project root. The canonical tree root is the project root.
    return Path(__file__).resolve().parents[3]


def software_revision() -> str:
    """Content fingerprint of the canonical source tree (no git available)."""
    root = src_root() / "src"
    h = hashlib.sha256()
    files = sorted(p for p in root.rglob("*.py")
                   if "__pycache__" not in p.parts and p.name != "__init__.py")
    for path in files:
        h.update(path.relative_to(root).as_posix().encode("utf-8", "replace"))
        h.update(path.read_bytes())
    return h.hexdigest()[:16]


def configuration_revision() -> str:
    """Content fingerprint of the rule configuration + scenario tuning."""
    payload = {
"ru_specs": {
                rid: {
                    k: RULE_SPECS[rid].__getattribute__(k)
                    for k in _SPEC_REQUIRED_KEYS
                    if k in RULE_SPECS[rid].__dataclass_fields__
                }
                for rid in sorted(RULE_SPECS)
            },
        "scenario_tuning": _SCENARIO_TUNING_SNAPSHOT,
    }
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def make_run_id(scenario_id: str, source_type: str, epoch: Optional[int] = None) -> str:
    epoch = epoch or int(time.time())
    return f"BENCH-V3-{scenario_id}-{source_type}-{epoch}"


def base_metadata(scenario_id: str, source_type: str,
                  benchmark_class: str, scenario_type: str = "") -> Dict:
    """Common protocol metadata for one v3 run record."""
    return {
        "benchmark_version": BENCHMARK_VERSION,
        "run_id": make_run_id(scenario_id, source_type),
        "timestamp": time.time(),
        "software_revision": software_revision(),
        "configuration_revision": configuration_revision(),
        "scenario_id": scenario_id,
        "scenario_type": scenario_type,
        "source_type": source_type,
        "random_seed": None,          # deterministic scenarios: no randomness
        "timing_mode": "virtual-paced-wall-clock",
        "benchmark_class": benchmark_class,
    }


def validate_schema(record: Dict) -> List[str]:
    """Return the required keys missing from a run record."""
    return [k for k in RUN_RECORD_SCHEMA if k not in record]


def validate_source_type(record: Dict) -> List[str]:
    """Return problems with the source-type labelling of a record."""
    problems = []
    st = record.get("source_type")
    if st not in SOURCE_TYPES:
        problems.append(f"unknown source_type: {st!r}")
    tm = record.get("timing_mode")
    if tm not in TIMING_MODES:
        problems.append(f"unknown timing_mode: {tm!r}")
    if st in ("recorded-real-drone", "sitl", "live-real-drone"):
        problems.append(
            "real-drone/SITL labels must not be used without a real "
            "telemetry source behind the stream")
    return problems