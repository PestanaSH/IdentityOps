"""Application settings, loaded exclusively from environment variables.

No secret has a default value in code: DATABASE_URL must be supplied by the environment.
"""

import ipaddress
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    database_url: str
    environment: Literal["development", "test", "production"] = "development"

    # Sessions
    session_ttl_hours: int = Field(default=8, ge=1, le=24)
    session_idle_minutes: int = Field(default=60, ge=5, le=24 * 60)
    cookie_secure: bool = True

    # Login throttling
    login_max_failures: int = Field(default=20, ge=3, le=100)
    login_lockout_minutes: int = Field(default=15, ge=1, le=24 * 60)
    login_ip_max_attempts_per_minute: int = Field(default=20, ge=5, le=1000)

    # HTTP
    # CIDRs of reverse proxies whose X-Forwarded-For is trusted (e.g. the frontend container network).
    # Empty = never trust X-Forwarded-For; the TCP peer address is used.
    trusted_proxies: Annotated[list[str], NoDecode] = Field(default_factory=list)
    cors_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # Ingestion
    demo_mode_enabled: bool = True
    max_import_bytes: int = Field(default=20_000_000, ge=10_000, le=200_000_000)
    # Background ingestion: worker threads per process and the cooperative time limit per assessment.
    ingest_workers: int = Field(default=2, ge=1, le=8)
    ingest_timeout_seconds: int = Field(default=600, ge=10, le=3600)
    # Risk acceptance: default and maximum validity (days) of an "accepted risk" decision.
    acceptance_default_days: int = Field(default=90, ge=1, le=365)
    acceptance_max_days: int = Field(default=365, ge=1, le=730)
    # Maintenance thread (stale jobs, expired acceptances); 0 disables it (then run `app.cli maintenance`).
    maintenance_interval_seconds: int = Field(default=900, ge=0, le=86_400)

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _split_proxies(cls, v: object) -> object:
        if isinstance(v, str):
            v = [p.strip() for p in v.split(",") if p.strip()]
        if isinstance(v, list):
            for cidr in v:
                ipaddress.ip_network(cidr, strict=False)  # raises ValueError if invalid
        return v

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    @model_validator(mode="after")
    def _production_guard(self) -> "Settings":
        if "*" in self.cors_origins:
            raise ValueError("CORS_ORIGINS must list explicit origins; '*' is not allowed with credentials")
        if self.environment == "production" and not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true in production")
        if self.environment == "production" and self.demo_mode_enabled:
            raise ValueError("DEMO_MODE_ENABLED must be false in production")
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
