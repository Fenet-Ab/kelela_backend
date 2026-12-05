"""Application configuration loaded from environment variables.

Secrets are never hardcoded. `.env` is used only for local development and is
excluded from version control; every value has a documented name in
`.env.example`.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/ directory (config.py -> core -> app -> backend)
BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Application ---
    app_name: str = "Kelela"
    app_env: Literal["development", "staging", "production", "testing"] = (
        "development"
    )

    # --- Database ---
    database_url: str
    test_database_url: str | None = None

    # --- Security ---
    secret_key: str
    # Session lifetime in minutes (named to match the Phase 2 spec). Applies to
    # opaque server-side sessions rather than bearer tokens.
    access_token_expire_minutes: int = 1440

    # --- CORS / cookies ---
    frontend_origin: str = "https://bruh-enat-hackaton-kelela-shield.vercel.app"
    session_cookie_name: str = "kelela_session"
    csrf_cookie_name: str = "kelela_csrf"
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"

    # --- API ---
    api_v1_prefix: str = "/api/v1"

    # --- Rate limiting ---
    rate_limit_enabled: bool = True
    auth_rate_limit_requests: int = 15
    auth_rate_limit_window_seconds: int = 60

    # --- Case management (Phase 4) ---
    # Authenticated case endpoints are already owner-scoped; this limit mainly
    # bounds accidental or scripted request storms per client.
    case_rate_limit_requests: int = 240
    case_rate_limit_window_seconds: int = 60

    # --- ActionBridge intelligence (Phase 3) ---
    # Google Gemini is optional. When GEMINI_API_KEY is unset, the analyze
    # endpoint still responds using the rule-based engine only, clearly
    # labelled as limited guidance (never as full AI analysis).
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-3.8-flash"
    gemini_timeout_seconds: int = 30
    # Maximum accepted description length. Longer input is rejected before any
    # analysis runs, bounding request size and provider cost.
    actionbridge_max_description_length: int = 5000
    actionbridge_rate_limit_requests: int = 10
    actionbridge_rate_limit_window_seconds: int = 60

    @field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, value: str) -> str:
        if not value or len(value) < 32:
            raise ValueError(
                "SECRET_KEY must be set and at least 32 characters long."
            )
        if value.lower().startswith("change_me"):
            raise ValueError("SECRET_KEY must be changed from the example value.")
        return value

    @field_validator("database_url", "test_database_url")
    @classmethod
    def _validate_database_url(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if not value.startswith("postgresql"):
            raise ValueError("DATABASE_URL must be a PostgreSQL connection URL.")
        return value

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def cookie_secure_effective(self) -> bool:
        """Secure is forced on in production or when SameSite=None is required."""
        return self.cookie_secure or self.is_production or (
            self.cookie_samesite == "none"
        )

    @property
    def session_max_age_seconds(self) -> int:
        return self.access_token_expire_minutes * 60

    @property
    def gemini_configured(self) -> bool:
        """True only when an API key is present (the model has a default)."""
        return bool(self.gemini_api_key and self.gemini_api_key.strip())

    @model_validator(mode="after")
    def _validate_combinations(self) -> "Settings":
        if self.access_token_expire_minutes <= 0:
            raise ValueError("ACCESS_TOKEN_EXPIRE_MINUTES must be positive.")
        if self.cookie_samesite == "none" and not self.cookie_secure_effective:
            raise ValueError(
                "SameSite=None requires Secure cookies; set COOKIE_SECURE=true."
            )
        if self.gemini_timeout_seconds <= 0:
            raise ValueError("GEMINI_TIMEOUT_SECONDS must be positive.")
        if self.actionbridge_max_description_length <= 0:
            raise ValueError(
                "ACTIONBRIDGE_MAX_DESCRIPTION_LENGTH must be positive."
            )
        if self.actionbridge_rate_limit_requests <= 0:
            raise ValueError(
                "ACTIONBRIDGE_RATE_LIMIT_REQUESTS must be positive."
            )
        if self.actionbridge_rate_limit_window_seconds <= 0:
            raise ValueError(
                "ACTIONBRIDGE_RATE_LIMIT_WINDOW_SECONDS must be positive."
            )
        if self.case_rate_limit_requests <= 0:
            raise ValueError("CASE_RATE_LIMIT_REQUESTS must be positive.")
        if self.case_rate_limit_window_seconds <= 0:
            raise ValueError("CASE_RATE_LIMIT_WINDOW_SECONDS must be positive.")
        return self


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance.

    Loading is cached so configuration is validated exactly once per process.
    """
    return Settings()  # type: ignore[call-arg]
