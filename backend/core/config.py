import json
from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


def _load_persisted() -> dict:
    """Load settings.json if it exists, returning {} otherwise."""
    try:
        sf = Path("data/settings.json")
        if sf.exists():
            return json.loads(sf.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


class Settings(BaseSettings):
    """Application settings loaded from environment / .env file."""

    # ── Auth ───────────────────────────────────────────────────────────
    AUTH_WHITELIST: str = ""

    @property
    def auth_tokens(self) -> set[str]:
        tokens = {t.strip() for t in self.AUTH_WHITELIST.split(",") if t.strip()}
        return tokens

    # ── Database ──────────────────────────────────────────────────────
    DATABASE_URL: str = ""

    DB_HOST: str = "localhost"
    DB_PORT: int = 5432
    DB_USER: str = "pentest"
    DB_PASSWORD: str = "pentest"
    DB_NAME: str = "pentest"

    @property
    def database_url(self) -> str:
        if self.DATABASE_URL:
            return self.DATABASE_URL
        return f"sqlite+aiosqlite:///./data/pentest.db"

    # ── Redis ─────────────────────────────────────────────────────────
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: str = ""
    REDIS_DB: int = 0

    @property
    def redis_url(self) -> str:
        if self.REDIS_PASSWORD:
            return f"redis://:{self.REDIS_PASSWORD}@{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"
        return f"redis://{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"

    # ── LLM ───────────────────────────────────────────────────────────
    LLM_API_KEY: str = ""
    DEEPSEEK_PRO_MODEL: str = "deepseek/deepseek-chat"
    DEEPSEEK_FLASH_MODEL: str = "deepseek/deepseek-chat"

    # ── Local vLLM ────────────────────────────────────────────────────
    VLLM_ENDPOINT: Optional[str] = None
    VLLM_MODEL_NAME: Optional[str] = None

    # ── Docker ────────────────────────────────────────────────────────
    DOCKER_SOCKET: str = ""

    # ── App ───────────────────────────────────────────────────────────
    APP_NAME: str = "Pentest Platform"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # ── Auth bypass ────────────────────────────────────────────────────
    BYPASS_AUTH: bool = False  # Set true to skip bearer-token validation

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
    )


settings = Settings()

# ── Apply persisted settings on top of .env at import time ──────────────
# This runs once when config.py is first imported, so everything downstream
# sees the correct values regardless of whether main.py lifespan ran.
_persisted = _load_persisted()
if _persisted:
    _map = [
        ("llm_api_key", "LLM_API_KEY"),
        ("deepseek_pro_model", "DEEPSEEK_PRO_MODEL"),
        ("deepseek_flash_model", "DEEPSEEK_FLASH_MODEL"),
        ("auth_whitelist", "AUTH_WHITELIST"),
    ]
    for _json_key, _field in _map:
        _val = _persisted.get(_json_key, "")
        if _val and getattr(settings, _field, "") != _val:
            setattr(settings, _field, _val)
