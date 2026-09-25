"""
Application settings loaded from environment / .env file.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "0.0.0.0"
    port: int = 8000
    capture_interface: Optional[str] = None
    local_subnet: str = "192.168.137.0/24"
    gateway_ip: Optional[str] = None
    update_interval_sec: float = 1.0
    flow_idle_timeout_sec: float = 30.0
    device_offline_sec: float = 15.0
    database_path: str = "data/nta.db"
    model_path: str = "models/traffic_classifier.joblib"
    capture_enabled: bool = True
    log_level: str = "INFO"
    bpf_filter: str = "ip"

    @property
    def db_path(self) -> Path:
        p = Path(self.database_path)
        if not p.is_absolute():
            p = ROOT_DIR / p
        return p

    @property
    def ml_model_path(self) -> Path:
        p = Path(self.model_path)
        if not p.is_absolute():
            p = ROOT_DIR / p
        return p


settings = Settings()
