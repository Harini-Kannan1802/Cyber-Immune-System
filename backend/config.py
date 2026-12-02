"""
Configuration settings for Cyber Immune System backend.
Uses standard Pydantic BaseModel with environment variable overrides.
"""
import os
from typing import Optional
from pathlib import Path
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DEFAULT_DB_FILE = DATA_DIR / "cyberimmune.db"

class Settings(BaseModel):
    SECRET_KEY: str = os.getenv("SECRET_KEY", "cyber_immune_system_jwt_super_secret_key_2026")
    DB_URL: str = os.getenv("DB_URL", f"sqlite:///{DEFAULT_DB_FILE.as_posix()}")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))
    ALGORITHM: str = "HS256"
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    COORDINATOR_URL: Optional[str] = os.getenv("COORDINATOR_URL", "http://localhost:8000")
    QUORUM_THRESHOLD: float = float(os.getenv("QUORUM_THRESHOLD", "0.6"))

    # Feature flag: allow executing defensive actions
    ALLOW_DANGEROUS_ACTIONS: bool = os.getenv("ALLOW_DANGEROUS_ACTIONS", "true").lower() in ("true", "1", "yes")

settings = Settings()
