"""Typed settings loaded from the environment (and `.env` in development)."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_JWT_SECRET = "dev-only-insecure-secret-change-me-0123456789"  # noqa: S105 - rejected in production
# A fixed Fernet key for local development only. Production refuses to start with it.
DEV_SECRETS_KEY = "ZGV2LW9ubHktZmVybmV0LWtleS0wMTIzNDU2Nzg5YWI="


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", env_ignore_empty=True, extra="ignore"
    )

    env: Literal["development", "test", "production"] = "development"
    app_version: str = "1.0.0"

    # Database. When unset, development starts an embedded PostgreSQL (pgserver) in EMBEDDED_PG_DIR.
    database_url: str | None = None
    embedded_pg_dir: str = ".pgdata"
    db_pool_size: int = 10
    db_max_overflow: int = 10

    # Browser origins allowed for CORS and the WebSocket Origin check (comma separated).
    web_origin: str = "http://localhost:3009"

    jwt_secret: str = DEV_JWT_SECRET
    access_token_ttl_seconds: int = 15 * 60
    refresh_token_ttl_days: int = 30
    refresh_reuse_grace_seconds: int = 30
    cookie_secure: bool = False
    ws_ticket_ttl_seconds: int = 30

    # Argon2id cost (OWASP baseline: m=19 MiB, t=2, p=1).
    argon2_memory_kib: int = 19_456
    argon2_time_cost: int = 2

    # Fernet key (urlsafe base64 of 32 bytes) for the few values that must be readable again.
    # Generate one with:
    # python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    secrets_key: str = DEV_SECRETS_KEY

    # Claude. Credentials come from ANTHROPIC_API_KEY or an `ant auth login` profile; without them
    # every AI feature falls back to its deterministic path and says so (`source`).
    ai_enabled: bool = True
    anthropic_model: str = "claude-opus-5-5"
    ai_timeout_seconds: float = 30.0

    # Public address of this API, for the addresses inside decoys. Empty: the first web origin,
    # whose `/api` leads here.
    public_api_url: str = ""

    # Reports to the company's own address.
    webhook_timeout_seconds: float = 8.0
    webhook_allow_private: bool = False  # only for tests on this machine

    # The demo company runs on its own clock: `sim_speed` simulated seconds per real second, and
    # only while somebody has the dashboard open.
    sim_speed: int = 120
    sim_tick_seconds: float = 2.0
    seed_weeks: int = 20
    install_weeks: int = 8  # so long the company lived without Kashif
    sim_max_days: int = 230  # the demo stops here, so that its database stays small

    # Background work.
    run_jobs: bool = True
    scheduler_interval_seconds: float = 1.0
    worker_poll_seconds: float = 1.0
    seed_on_empty: bool = True

    rate_limit_enabled: bool = True
    log_level: str = "INFO"
    log_json: bool | None = Field(default=None, description="Defaults to JSON logs in production.")

    @model_validator(mode="after")
    def _check_production(self) -> "Settings":
        if self.env == "production":
            if self.jwt_secret == DEV_JWT_SECRET or len(self.jwt_secret) < 32:
                raise ValueError("JWT_SECRET must be set to a random value of 32+ characters")
            if self.secrets_key == DEV_SECRETS_KEY:
                raise ValueError("SECRETS_KEY must be set to a Fernet key in production")
            if not self.database_url:
                raise ValueError("DATABASE_URL is required in production")
        return self

    @property
    def allowed_origins(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.web_origin.split(",") if o.strip()]

    @property
    def api_url(self) -> str:
        return self.public_api_url.rstrip("/") or self.allowed_origins[0]

    @property
    def json_logs(self) -> bool:
        return self.log_json if self.log_json is not None else self.env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
