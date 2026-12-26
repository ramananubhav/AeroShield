"""
AERO-SHIELD Configuration Loader
"""

import yaml
import os
from typing import Any


class Config:
    """Configuration manager for AERO-SHIELD."""
    
    def __init__(self, config_path: str = None):
        if config_path is None:
            config_path = os.path.join(
                os.path.dirname(__file__), "..", "..", "config", "default.yaml"
            )
            project_config = os.path.join(
                os.path.dirname(__file__), "..", "config", "default.yaml"
            )
            if os.path.exists(project_config):
                config_path = project_config
        
        self.config_path = config_path
        self._config = self._load()
        self._dvd_config = self._load_dvd()
    
    def _load(self) -> dict:
        """Load configuration from YAML file."""
        if os.path.exists(self.config_path):
            with open(self.config_path, 'r') as f:
                return yaml.safe_load(f)
        return {}

    def _load_dvd(self) -> dict:
        """Load Damn Vulnerable Drone serving ports configuration."""
        dvd_path = os.path.join(os.path.dirname(self.config_path), "dvd.yaml")
        if os.path.exists(dvd_path):
            with open(dvd_path, 'r') as f:
                return yaml.safe_load(f) or {}
        return {}
    
    def get(self, *keys, default=None) -> Any:
        """Get nested config value."""
        value = self._config
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key, default)
            else:
                return default
        return value
    
    @property
    def system_name(self) -> str:
        return self.get("system", "name", default="AERO-SHIELD")
    
    @property
    def system_version(self) -> str:
        return self.get("system", "version", default="0.1.0")
    
    @property
    def drone_id(self) -> str:
        return self.get("system", "drone_id", default="UAV-01")
    
    @property
    def flight_id(self) -> str:
        return self.get("system", "flight_id", default="FLIGHT-001")
    
    @property
    def detection(self) -> dict:
        return self.get("detection", default={})
    
    @property
    def fusion(self) -> dict:
        return self.get("fusion", default={})
    
    @property
    def alerting(self) -> dict:
        return self.get("alerting", default={})

    @property
    def dvd(self) -> dict:
        return self._dvd_config


# Global config instance
config = Config()
