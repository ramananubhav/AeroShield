"""
AERO-SHIELD Active Harness
Deterministic live-attack scenarios run through the canonical ingestion path
(MAVLinkListener -> IDSEngine) with independent ground truth and latency.
"""

from src.harness.ground_truth import ActiveGroundTruth
from src.harness.flight import Drone
from src.harness.scenarios import (
    ActiveScenario,
    ActiveScenarioConfig,
    HarnessStep,
    ALL_ACTIVE_SCENARIOS,
    build_active_scenario,
)
from src.harness.harness import (
    ActiveHarness,
    AlertRow,
    HarnessRunResult,
    run_active_scenario,
)

__all__ = [
    "ActiveGroundTruth",
    "Drone",
    "ActiveScenario",
    "ActiveScenarioConfig",
    "HarnessStep",
    "ALL_ACTIVE_SCENARIOS",
    "build_active_scenario",
    "ActiveHarness",
    "AlertRow",
    "HarnessRunResult",
    "run_active_scenario",
]