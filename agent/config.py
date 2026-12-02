"""
Agent configuration loader.
Reads from agent_config.json and generates a new UUID if not yet configured.
"""

import json
import uuid
import os
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

CONFIG_FILE = Path(__file__).parent / "agent_config.json"

DEFAULT_CONFIG = {
    "agent_id": None,          # Generated on first run
    "auth_token": None,
    "server_url": "http://localhost:8000",
    "enrollment_token": None,
    "heartbeat_interval": 30,  # seconds
    "telemetry_interval": 60,  # seconds
    "log_level": "INFO",
    "reconnect_base_delay": 2,
    "reconnect_max_delay": 120,
}


class AgentConfig:
    def __init__(self, config_path: Path = CONFIG_FILE):
        self.config_path = config_path
        self._data: dict = {}
        self.load()

    def load(self):
        """Load config from file, filling in defaults for missing keys."""
        if self.config_path.exists():
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    self._data = json.load(f)
                logger.info("Config loaded from %s", self.config_path)
            except (json.JSONDecodeError, OSError) as e:
                logger.warning("Failed to read config (%s); starting with defaults.", e)
                self._data = {}
        else:
            logger.info("No config file found at %s; will create on first save.", self.config_path)
            self._data = {}

        # Fill defaults
        for key, default_value in DEFAULT_CONFIG.items():
            self._data.setdefault(key, default_value)

        # Auto-generate agent_id if absent
        if not self._data.get("agent_id"):
            self._data["agent_id"] = str(uuid.uuid4())
            logger.info("Generated new agent_id: %s", self._data["agent_id"])
            self.save()

    def save(self):
        """Persist current config to disk."""
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self._data, f, indent=2)
        logger.debug("Config saved to %s", self.config_path)

    # ------------------------------------------------------------------
    # Property accessors
    # ------------------------------------------------------------------

    @property
    def agent_id(self) -> str:
        return self._data["agent_id"]

    @property
    def auth_token(self) -> str | None:
        return self._data.get("auth_token")

    @auth_token.setter
    def auth_token(self, value: str):
        self._data["auth_token"] = value
        self.save()

    @property
    def server_url(self) -> str:
        return self._data.get("server_url", "http://localhost:8000")

    @server_url.setter
    def server_url(self, value: str):
        self._data["server_url"] = value.rstrip("/")
        self.save()

    @property
    def enrollment_token(self) -> str | None:
        return self._data.get("enrollment_token")

    @enrollment_token.setter
    def enrollment_token(self, value: str):
        self._data["enrollment_token"] = value
        self.save()

    @property
    def heartbeat_interval(self) -> int:
        return int(self._data.get("heartbeat_interval", 30))

    @property
    def telemetry_interval(self) -> int:
        return int(self._data.get("telemetry_interval", 60))

    @property
    def log_level(self) -> str:
        return self._data.get("log_level", "INFO").upper()

    @property
    def reconnect_base_delay(self) -> int:
        return int(self._data.get("reconnect_base_delay", 2))

    @property
    def reconnect_max_delay(self) -> int:
        return int(self._data.get("reconnect_max_delay", 120))

    def update(self, **kwargs):
        """Update multiple config keys at once and save."""
        self._data.update(kwargs)
        self.save()

    def is_enrolled(self) -> bool:
        return bool(self._data.get("auth_token"))

    def __repr__(self):
        safe = {k: v for k, v in self._data.items() if k not in ("auth_token", "enrollment_token")}
        return f"AgentConfig({safe})"
