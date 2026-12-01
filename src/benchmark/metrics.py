# ============================================
# FILE: src/benchmark/metrics.py
# DESCRIPTION: Metric calculation functions
# ============================================

from typing import List, Dict
from src.models import SecurityAlert
from src.models.ground_truth import GroundTruthRecord


def accuracy(detections: List[SecurityAlert], ground_truths: List[GroundTruthRecord]) -> float:
    """
    Calculate accuracy.
    
    Args:
        detections: List of detected alerts
        ground_truths: List of ground truth records
        
    Returns:
        Accuracy as a float between 0 and 1
    """
    if not ground_truths:
        return 0.0
    
    total = len(ground_truths)
    correct = 0
    
    for gt in ground_truths:
        if gt.is_attack:
            # Check if any detection matches this attack
            for det in detections:
                if det.timestamp >= gt.attack_start and det.timestamp <= gt.attack_end:
                    correct += 1
                    break
        else:
            # Benign scenario - should have no alerts
            has_alerts = any(
                det.timestamp >= gt.start_time and det.timestamp <= gt.end_time
                for det in detections
            )
            if not has_alerts:
                correct += 1
    
    return correct / total if total > 0 else 0.0


def false_positive_rate(detections: List[Alert], ground_truths: List[GroundTruthRecord]) -> float:
    """
    Calculate false positive rate.
    
    Args:
        detections: List of detected alerts
        ground_truths: List of ground truth records
        
    Returns:
        False positive rate
    """
    benign_scenarios = [gt for gt in ground_truths if not gt.is_attack]
    if not benign_scenarios:
        return 0.0
    
    fp = 0
    for gt in benign_scenarios:
        for det in detections:
            if det.timestamp >= gt.start_time and det.timestamp <= gt.end_time:
                fp += 1
    
    return fp / len(benign_scenarios) if benign_scenarios else 0.0


def false_negative_rate(detections: List[Alert], ground_truths: List[GroundTruthRecord]) -> float:
    """
    Calculate false negative rate.
    
    Args:
        detections: List of detected alerts
        ground_truths: List of ground truth records
        
    Returns:
        False negative rate
    """
    attack_scenarios = [gt for gt in ground_truths if gt.is_attack]
    if not attack_scenarios:
        return 0.0
    
    fn = 0
    for gt in attack_scenarios:
        detected = False
        for det in detections:
            if det.timestamp >= gt.attack_start and det.timestamp <= gt.attack_end:
                detected = True
                break
        if not detected:
            fn += 1
    
    return fn / len(attack_scenarios) if attack_scenarios else 0.0


def detection_latency(detections: List[Alert], ground_truths: List[GroundTruthRecord]) -> float:
    """
    Calculate median detection latency.
    
    Args:
        detections: List of detected alerts
        ground_truths: List of ground truth records
        
    Returns:
        Median latency in milliseconds
    """
    latencies = []
    
    for gt in ground_truths:
        if not gt.is_attack:
            continue
        
        for det in detections:
            if det.timestamp >= gt.attack_start and det.timestamp <= gt.attack_end:
                latency = (det.timestamp - gt.attack_start) * 1000  # Convert to ms
                latencies.append(latency)
                break
    
    if not latencies:
        return 0.0
    
    latencies.sort()
    mid = len(latencies) // 2
    if len(latencies) % 2 == 0:
        return (latencies[mid - 1] + latencies[mid]) / 2
    return latencies[mid]


def attack_coverage(detections: List[Alert], scenarios: List) -> float:
    """
    Calculate attack coverage.
    
    Args:
        detections: List of detected alerts
        scenarios: List of scenarios
        
    Returns:
        Coverage as a float between 0 and 1
    """
    attack_scenarios = [s for s in scenarios if s.get_ground_truth().is_attack]
    if not attack_scenarios:
        return 0.0
    
    covered = 0
    for scenario in attack_scenarios:
        gt = scenario.get_ground_truth()
        for det in detections:
            if det.timestamp >= gt.attack_start and det.timestamp <= gt.attack_end:
                covered += 1
                break
    
    return covered / len(attack_scenarios)
