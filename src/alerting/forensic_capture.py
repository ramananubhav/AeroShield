"""
AERO-SHIELD Forensic Evidence Capture
Automatically captures evidence for forensic investigation.
"""

import json
import os
import time
from dataclasses import asdict
from typing import List

from src.models import UAVEvent, SecurityAlert


class ForensicCapture:
    """Automatically captures evidence for forensic investigation."""

    def __init__(self, run_id: str, output_dir: str = "runs"):
        """
        Initialize forensic capture.

        Args:
            run_id: Unique run identifier
            output_dir: Base output directory
        """
        self.run_id = run_id
        self.output_dir = os.path.join(output_dir, run_id)
        os.makedirs(self.output_dir, exist_ok=True)

        self.events_file = os.path.join(self.output_dir, "events.jsonl")
        self.alerts_file = os.path.join(self.output_dir, "alerts.jsonl")
        self.state_file = os.path.join(self.output_dir, "state.jsonl")

        self.event_count = 0
        self.alert_count = 0
        self.start_time = time.time()

    def capture_alert(self, alert: SecurityAlert) -> None:
        """
        Capture alert evidence.

        Args:
            alert: SecurityAlert to capture
        """
        with open(self.alerts_file, "a") as f:
            f.write(json.dumps(asdict(alert)) + "\n")
        self.alert_count += 1

    def capture_event(self, event: UAVEvent) -> None:
        """
        Capture event evidence.

        Args:
            event: UAVEvent to capture
        """
        with open(self.events_file, "a") as f:
            f.write(json.dumps(asdict(event)) + "\n")
        self.event_count += 1

    def capture_state(self, state: dict) -> None:
        """
        Capture state snapshot.

        Args:
            state: State dictionary to capture
        """
        with open(self.state_file, "a") as f:
            f.write(json.dumps({"timestamp": time.time(), **state}) + "\n")

    def save_run(self) -> str:
        """
        Save run metadata.

        Returns:
            Path to run directory
        """
        metadata = {
            "run_id": self.run_id,
            "start_time": self.start_time,
            "end_time": time.time(),
            "event_count": self.event_count,
            "alert_count": self.alert_count,
            "duration": time.time() - self.start_time,
        }

        metadata_file = os.path.join(self.output_dir, "metadata.json")
        with open(metadata_file, "w") as f:
            json.dump(metadata, f, indent=2)

        return self.output_dir

    def get_run_path(self) -> str:
        """Get run output path."""
        return self.output_dir