import os as _os
_os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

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


def _bootstrap_providers_from_legacy(s: "Settings", persisted: dict) -> dict:
    """Create default provider configs from legacy LLM_API_KEY / model fields."""
    from core.model_providers import PROVIDER_DEFAULTS, ProviderConfig, ProviderType
    providers: dict[str, ProviderConfig] = {}
    for ptype in ProviderType:
        cfg = PROVIDER_DEFAULTS[ptype].model_copy()
        if ptype == ProviderType.DEEPSEEK:
            key = persisted.get("llm_api_key", s.LLM_API_KEY)
            cfg.api_key = key
            cfg.enabled = bool(key)
            cfg.pro_model = persisted.get("deepseek_pro_model", s.DEEPSEEK_PRO_MODEL)
            cfg.flash_model = persisted.get("deepseek_flash_model", s.DEEPSEEK_FLASH_MODEL)
        providers[ptype.value] = cfg
    return providers


def _init_providers(s: "Settings", persisted: dict) -> dict:
    """Initialize provider configs from persisted settings or legacy fields."""
    from core.model_providers import ProviderConfig, ProviderType
    if "providers" in persisted and persisted["providers"]:
        providers: dict[str, ProviderConfig] = {}
        for ptype in ProviderType:
            key = ptype.value
            if key in persisted["providers"]:
                providers[key] = ProviderConfig(**persisted["providers"][key])
        if providers:
            return providers
    return _bootstrap_providers_from_legacy(s, persisted)


class Settings(BaseSettings):
    """Application settings loaded from environment / .env file."""

    # ── Auth ───────────────────────────────────────────────────────────
    AUTH_WHITELIST: str = ""

    @property
    def auth_tokens(self) -> set[str]:
        tokens = {t.strip() for t in self.AUTH_WHITELIST.split(",") if t.strip()}
        return tokens

    @property
    def cors_origins(self) -> list[str]:
        if not self.CORS_ORIGINS.strip():
            return ["*"]
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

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

    # ── NVD CVE ───────────────────────────────────────────────────────
    NVD_API_KEY: str = ""  # free from https://nvd.nist.gov/developers/request-an-api-key

    # ── Docker ────────────────────────────────────────────────────────
    DOCKER_SOCKET: str = ""

    # ── App ───────────────────────────────────────────────────────────
    APP_NAME: str = "Pentest Platform"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    LOG_LEVEL_PER_MODULE: str = ""  # format: "module=LEVEL,module=LEVEL" (e.g. "agents=DEBUG,api=WARNING")

    # ── RBAC ────────────────────────────────────────────────────────────
    RBAC_ENABLED: bool = False  # Set true to enable multi-tenant RBAC (User model + scoped queries)

    # ── Auth bypass ────────────────────────────────────────────────────
    BYPASS_AUTH: bool = False  # Set true to skip bearer-token validation

    # ── Token security ────────────────────────────────────────────────
    SECRET_KEY: str = ""  # Used as PBKDF2 salt for token hashing; auto-generated in deploy/start.sh

    # ── CORS ──────────────────────────────────────────────────────────
    CORS_ORIGINS: str = ""  # Comma-separated allowed origins; defaults to ["*"] when empty

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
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
        ("nvd_api_key", "NVD_API_KEY"),
    ]
    for _json_key, _field in _map:
        _val = _persisted.get(_json_key, "")
        if _val and getattr(settings, _field, "") != _val:
            setattr(settings, _field, _val)

# Always initialize providers (from persisted if present, else bootstrap from legacy)
settings.__dict__["_providers"] = _init_providers(settings, _persisted)


@property  # type: ignore[misc]
def _get_providers(self) -> dict:
    return self.__dict__.get("_providers", {})


Settings.providers = _get_providers  # type: ignore[assignment]
