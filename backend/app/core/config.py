"""
Central application configuration.

All values are sourced from environment variables (see .env.example at the
project root). This module implements the configuration surface required by
Layer 2 (API Gateway) and Layer 3 (Core AI Engine) of the system
architecture described in the graduation report (Table 5: System
Architecture - Layer Summary).
"""
from functools import lru_cache
from typing import List, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # --- General ---
    APP_NAME: str = "AI-Powered Security Vulnerability Interpretation Assistant"
    ENVIRONMENT: Literal["development", "production", "testing"] = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api"

    # --- Security / Auth (FR-09) ---
    JWT_SECRET_KEY: str = Field(default="CHANGE_ME_super_secret_key_for_dev_only")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7

    # --- CORS ---
    # Stored as the raw comma-separated string on purpose: pydantic-settings
    # treats a List[str]-typed field as a "complex type" and tries to
    # JSON-decode the env var *before* any field_validator runs, which
    # crashes on a plain "http://a,http://b" value (not valid JSON). Keeping
    # this a plain str sidesteps that entirely; `cors_origins` below is the
    # parsed list every consumer should actually use.
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000"

    @property
    def cors_origins(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    # --- Database (Layer 4: Data Service Layer - PostgreSQL 16) ---
    DATABASE_URL: str = "postgresql+asyncpg://vuln_user:vuln_pass@postgres:5432/vuln_assistant"
    DATABASE_URL_SYNC: str = "postgresql+psycopg2://vuln_user:vuln_pass@postgres:5432/vuln_assistant"

    # --- Redis Cache (Layer 4) ---
    REDIS_URL: str = "redis://redis:6379/0"
    CVE_CACHE_TTL_SECONDS: int = 24 * 60 * 60  # 24h TTL per report section 3.12

    # --- NVD REST API v2 (Layer 4) ---
    NVD_API_BASE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: str | None = None  # optional but raises NVD rate limit from 5/30s to 50/30s
    NVD_REQUEST_TIMEOUT_SECONDS: float = 15.0
    NVD_MAX_RETRIES: int = 3

    # --- AI Engine (Layer 3: Core AI Engine) ---
    # "openai" / "anthropic" are the providers named in the report (section
    # 3.11). "gemini" and "groq" are additionally supported as free-tier,
    # no-credit-card alternatives (both expose an OpenAI-compatible chat
    # completions endpoint, so they reuse the same client code path).
    AI_PROVIDER: Literal["openai", "anthropic", "gemini", "groq"] = "gemini"
    OPENAI_API_KEY: str | None = None
    OPENAI_MODEL: str = "gpt-4-turbo"
    ANTHROPIC_API_KEY: str | None = None
    ANTHROPIC_MODEL: str = "claude-3-5-sonnet-20241022"
    GEMINI_API_KEY: str | None = None
    GEMINI_MODEL: str = "gemini-3.8-flash"
    GEMINI_BASE_URL: str = "https://generativelanguage.googleapis.com/v1beta/openai/"
    GROQ_API_KEY: str | None = None
    GROQ_MODEL: str = "openai/gpt-oss-20b"
    GROQ_BASE_URL: str = "https://api.groq.com/openai/v1"
    AI_TEMPERATURE: float = 0.2  # report section 3.14: "Temperature is set to 0.2"
    # Per-attempt HTTP timeout for a single AI provider call. Lowered from
    # an original 45.0: combined with _dispatch's own retry (2 attempts,
    # see ai_engine.py), a 45s timeout meant a single stuck/overloaded
    # provider could take ~90s+ before _dispatch gave up and returned
    # control to complete()'s provider-fallback logic - long past any
    # reasonable proxy timeout (nginx.conf's 90s was itself only just long
    # enough) and the report's own NFR-01 response-time target. A real,
    # healthy completion normally returns in a few seconds; 20s is already
    # generous slack above that, so this bounds one provider's worst case
    # to roughly 2x20s (+ a few seconds of retry backoff) before falling
    # over to AI_FALLBACK_PROVIDER instead.
    AI_REQUEST_TIMEOUT_SECONDS: float = 20.0
    # If AI_PROVIDER's call fails specifically because its free-tier daily
    # quota is exhausted (HTTP 429), automatically retry the same request
    # against this second provider instead of failing outright. Free-tier
    # daily quotas can be as low as ~20 requests/day for some Gemini models,
    # so this keeps the assistant usable across a demo/grading session
    # without paying for either provider. Set to "none" to disable.
    AI_FALLBACK_PROVIDER: Literal["openai", "anthropic", "gemini", "groq", "none"] = "groq"

    # Report section 3.13 ("AI Model Development"): the three successive
    # prompt-development stages. "cot" (Chain-of-Thought, built on top of the
    # few-shot exemplars) is the final, most-developed stage and the
    # production default; "zero_shot" and "few_shot" exist so the earlier
    # stages can actually be run and compared for the evaluation section,
    # not just described. See app/services/prompts.py.
    AI_PROMPT_STRATEGY: Literal["zero_shot", "few_shot", "cot"] = "cot"

    # --- Encryption at rest (NFR-05) ------------------------------------
    # Base64-encoded 32-byte (AES-256) key used to encrypt the sensitive
    # `query_history.result_json` column (the full interpretation report,
    # which may echo back a user-specified technology stack/version) before
    # it is written to PostgreSQL. Generate one with:
    #   python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
    # If unset, a key is deterministically derived from JWT_SECRET_KEY so
    # the app still runs out of the box in development - but that fallback
    # means encryption is only as strong as JWT_SECRET_KEY, so production
    # deployments should set a dedicated ENCRYPTION_KEY. See
    # app/core/crypto.py and README "Encryption at Rest".
    ENCRYPTION_KEY: str | None = None

    # --- Rate limiting (Layer 2: API Gateway) ---
    RATE_LIMIT_PER_MINUTE: int = 60

    # --- Scheduler (FR-10: Database Sync) ---
    NVD_SYNC_CRON_HOUR: int = 3  # default: daily at 03:00
    NVD_SYNC_ENABLED: bool = True

    # --- Logging & audit (Layer 5) ---
    LOG_LEVEL: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
