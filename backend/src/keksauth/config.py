"""Application settings loaded from environment variables and `.env`."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _detect_project_root() -> Path:
    override = os.getenv("KEKSAUTH_PROJECT_ROOT")
    if override:
        return Path(override).resolve()
    return Path(__file__).resolve().parents[3]


PROJECT_ROOT = _detect_project_root()


class Settings(BaseSettings):
    """Runtime configuration for KeksAuth."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    database_url: str = Field(
        default="postgresql+asyncpg://127.0.0.1:5432/keksauth",
    )
    db_pool_size: int = Field(default=5, ge=1)
    db_max_overflow: int = Field(default=10, ge=0)
    db_ssl_mode: Literal["prefer", "require", "verify-ca", "verify-full", "disable"] = Field(
        default="prefer",
    )
    issuer_url: str = Field(default="http://localhost:8000")
    cors_origins: list[str] = Field(default_factory=list)
    forwarded_allow_ips: str = Field(default="127.0.0.1")

    cookie_name: str = Field(default="keksauth_sso_session")
    cookie_secure: bool = Field(default=True)
    cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")

    access_token_ttl_minutes: int = Field(default=15, ge=1)
    id_token_ttl_minutes: int = Field(default=15, ge=1)
    refresh_token_ttl_days: int = Field(default=30, ge=1)
    sso_session_ttl_days: int = Field(default=30, ge=1)
    auth_code_ttl_seconds: int = Field(default=60, ge=10)

    signing_private_key_path: Path = Field(default=Path("keys/ed25519_private.pem"))

    bootstrap_admin_login: str | None = Field(default=None)
    bootstrap_admin_password: str | None = Field(default=None)
    bootstrap_admin_email: str | None = Field(default=None)

    seed_demo_client: bool = Field(default=False)
    demo_client_id: str = Field(default="keksauth-demo")
    demo_client_secret: str = Field(default="")
    demo_client_name: str = Field(default="Demo Site")
    demo_redirect_uris: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:9000/callback",
            "http://127.0.0.1:9000/callback",
        ]
    )

    serve_frontend_dist: bool = Field(default=True)

    origin_secret: str = Field(default="")

    turnstile_enabled: bool = Field(default=False)
    turnstile_site_key: str = Field(default="")
    turnstile_secret_key: str = Field(default="")
    turnstile_expected_hostnames: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_cookie_security(self) -> Settings:
        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true when COOKIE_SAMESITE='none'")
        if self.turnstile_enabled:
            if not self.turnstile_site_key.strip():
                raise ValueError("TURNSTILE_SITE_KEY is required when TURNSTILE_ENABLED=true")
            if not self.turnstile_secret_key.strip():
                raise ValueError("TURNSTILE_SECRET_KEY is required when TURNSTILE_ENABLED=true")
        return self

    @property
    def normalized_issuer(self) -> str:
        """Return issuer URL without trailing slash."""
        return self.issuer_url.rstrip("/")

    @property
    def resolved_private_key_path(self) -> Path:
        """Resolve Ed25519 signing key path relative to project root if not absolute."""
        if self.signing_private_key_path.is_absolute():
            return self.signing_private_key_path
        return PROJECT_ROOT / self.signing_private_key_path

    @property
    def frontend_dist_dir(self) -> Path:
        """Location of built Vite frontend bundle."""
        return PROJECT_ROOT / "frontend" / "dist"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()


__all__ = ["PROJECT_ROOT", "Settings", "get_settings"]
