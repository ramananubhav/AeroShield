# ============================================
# FILE: src/alerting/risk_score.py
# DESCRIPTION: Dynamic risk score for real-time security posture
# ============================================

import time
from typing import List, Dict
from src.models import SecurityAlert


class DynamicRiskScore:
    """Real-time risk score for a drone."""

    LOW_THRESHOLD = 30
    ELEVATED_THRESHOLD = 60
    HIGH_THRESHOLD = 80

    SEVERITY_POINTS = {
        "INFO": 1,
        "LOW": 5,
        "MEDIUM": 10,
        "HIGH": 20,
        "CRITICAL": 40
    }

    def __init__(self, drone_id: str):
        """
        Initialize risk score.

        Args:
            drone_id: Drone identifier
        """
        self.drone_id = drone_id
        self.score = 0.0
        self.last_update = time.time()
        self.alert_history: List[Dict] = []

    def add_alert(self, alert: SecurityAlert) -> None:
        """
        Add an alert to the risk score.

        Args:
            alert: SecurityAlert to add
        """
        points = self.SEVERITY_POINTS.get(alert.severity, 0)
        self.score += points
        self.score = min(self.score, 100.0)  # Cap at 100
        self.last_update = time.time()
        
        self.alert_history.append({
            "alert_id": alert.alert_id,
            "severity": alert.severity,
            "points": points,
            "timestamp": alert.timestamp,
            "rule_id": alert.rule_id
        })

    def _recalculate(self) -> None:
        """Recalculate the risk score with decay."""
        now = time.time()
        elapsed = now - self.last_update
        decay = elapsed * 0.1  # 0.1 points per second
        self.score = max(0, self.score - decay)
        self.last_update = now

    def get_risk_level(self) -> str:
        """
        Get risk level category.

        Returns:
            Risk level string
        """
        self._recalculate()
        
        if self.score <= self.LOW_THRESHOLD:
            return "LOW"
        elif self.score <= self.ELEVATED_THRESHOLD:
            return "ELEVATED"
        elif self.score <= self.HIGH_THRESHOLD:
            return "HIGH"
        else:
            return "CRITICAL"

    def get_contributing_factors(self, top_n: int = 5) -> List[Dict]:
        """
        Get top contributing factors.

        Args:
            top_n: Number of factors to return

        Returns:
            List of contributing factors
        """
        # Group by rule_id and sum points
        factors = {}
        for alert in self.alert_history:
            rule_id = alert["rule_id"]
            if rule_id not in factors:
                factors[rule_id] = {"rule_id": rule_id, "total_points": 0, "count": 0}
            factors[rule_id]["total_points"] += alert["points"]
            factors[rule_id]["count"] += 1
        
        # Sort by total points
        sorted_factors = sorted(factors.values(), key=lambda x: x["total_points"], reverse=True)
        return sorted_factors[:top_n]

    def get_recommendation(self) -> str:
        """
        Get recommendation based on risk level.

        Returns:
            Recommendation string
        """
        level = self.get_risk_level()
        
        if level == "LOW":
            return "Normal operation. Continue monitoring."
        elif level == "ELEVATED":
            return "Increased monitoring recommended. Review recent alerts."
        elif level == "HIGH":
            return "Active threats detected. Consider aborting mission and investigating."
        else:
            return "CRITICAL: Immediate action required. Land drone and investigate."

    def get_score_data(self) -> Dict:
        """
        Get complete score data.

        Returns:
            Dictionary with all score information
        """
        self._recalculate()
        return {
            "drone_id": self.drone_id,
            "score": round(self.score, 1),
            "level": self.get_risk_level(),
            "recommendation": self.get_recommendation(),
            "contributing_factors": self.get_contributing_factors(),
            "total_alerts": len(self.alert_history),
            "last_update": self.last_update
        }
