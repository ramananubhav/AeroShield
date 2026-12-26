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

    def __init__(self, run_id: str, output_dir: str = "runs",
                 max_file_bytes: int = 50 * 1024 * 1024, backup_count: int = 3):
        """
        Initialize forensic capture.

        Args:
            run_id: Unique run identifier
            output_dir: Base output directory
            max_file_bytes: Rotate JSONL files once they reach this size (0 disables)
            backup_count: Number of rotated backup files to retain per stream
        """
        self.run_id = run_id
        self.output_dir = os.path.join(output_dir, run_id)
        os.makedirs(self.output_dir, exist_ok=True)

        self.events_file = os.path.join(self.output_dir, "events.jsonl")
        self.alerts_file = os.path.join(self.output_dir, "alerts.jsonl")
        self.state_file = os.path.join(self.output_dir, "state.jsonl")

        self.max_file_bytes = max_file_bytes
        self.backup_count = backup_count

        self.event_count = 0
        self.alert_count = 0
        self.start_time = time.time()

    def _rotate_if_needed(self, path: str) -> None:
        """Rotate ``path`` -> ``path.1`` .. ``path.<backup_count>`` when oversized."""
        if self.max_file_bytes <= 0 or self.backup_count <= 0:
            return
        if not os.path.exists(path) or os.path.getsize(path) < self.max_file_bytes:
            return
        for idx in range(self.backup_count, 0, -1):
            src = path if idx == 1 else f"{path}.{idx - 1}"
            dst = f"{path}.{idx}"
            if os.path.exists(src):
                os.replace(src, dst)

    def _append_jsonl(self, path: str, record: dict) -> None:
        """Rotate if needed and append one JSONL line."""
        self._rotate_if_needed(path)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

    def capture_alert(self, alert: SecurityAlert) -> None:
        """
        Capture alert evidence.

        Args:
            alert: SecurityAlert to capture
        """
        self._append_jsonl(self.alerts_file, asdict(alert))
        self.alert_count += 1

    def capture_event(self, event: UAVEvent) -> None:
        """
        Capture event evidence.

        Args:
            event: UAVEvent to capture
        """
        self._append_jsonl(self.events_file, asdict(event))
        self.event_count += 1

    def capture_state(self, state: dict) -> None:
        """
        Capture state snapshot.

        Args:
            state: State dictionary to capture
        """
        self._append_jsonl(self.state_file, {"timestamp": time.time(), **state})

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