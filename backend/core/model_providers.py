"""
Multi-provider model configuration for the LLM router.

Supports DeepSeek, OpenAI, Anthropic, Groq, and local (vLLM-compatible) providers.
Each provider holds its own API key, base URL, and model name pair (pro / flash).
"""
from enum import Enum
from typing import Dict, Optional

from pydantic import BaseModel, Field


class ProviderType(str, Enum):
    DEEPSEEK = "deepseek"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GROQ = "groq"
    LOCAL = "local"


class ProviderConfig(BaseModel):
    provider: ProviderType
    enabled: bool = False
    api_key: str = ""
    api_base: str = ""
    pro_model: str = ""
    flash_model: str = ""

    def to_dict(self) -> dict:
        return self.model_dump()

    @classmethod
    def from_dict(cls, data: dict) -> "ProviderConfig":
        return cls(**data)


PROVIDER_DEFAULTS: Dict[ProviderType, ProviderConfig] = {
    ProviderType.DEEPSEEK: ProviderConfig(
        provider=ProviderType.DEEPSEEK,
        enabled=True,
        api_base="https://api.deepseek.com",
        pro_model="deepseek/deepseek-chat",
        flash_model="deepseek/deepseek-chat",
    ),
    ProviderType.OPENAI: ProviderConfig(
        provider=ProviderType.OPENAI,
        enabled=False,
        api_base="https://api.openai.com/v1",
        pro_model="openai/gpt-4o",
        flash_model="openai/gpt-4o-mini",
    ),
    ProviderType.ANTHROPIC: ProviderConfig(
        provider=ProviderType.ANTHROPIC,
        enabled=False,
        api_base="",
        pro_model="anthropic/claude-sonnet-4-20250514",
        flash_model="anthropic/claude-haiku-3-5-20241022",
    ),
    ProviderType.GROQ: ProviderConfig(
        provider=ProviderType.GROQ,
        enabled=False,
        api_base="https://api.groq.com/openai/v1",
        pro_model="groq/deepseek-r1-distill-llama-70b",
        flash_model="groq/llama-3.3-70b-versatile",
    ),
    ProviderType.LOCAL: ProviderConfig(
        provider=ProviderType.LOCAL,
        enabled=False,
        api_base="http://localhost:8000/v1",
        pro_model="local-model",
        flash_model="local-model",
    ),
}


def _provider_for_model(model: str) -> Optional[ProviderType]:
    """Infer provider from LiteLLM model prefix."""
    if not model:
        return None
    prefix = model.split("/")[0].lower()
    if prefix in ("deepseek",):
        return ProviderType.DEEPSEEK
    if prefix in ("openai", "gpt", "o1", "o3", "o4"):
        return ProviderType.OPENAI
    if prefix in ("anthropic", "claude"):
        return ProviderType.ANTHROPIC
    if prefix in ("groq",):
        return ProviderType.GROQ
    return None


def load_providers_from_persisted(persisted: dict) -> Dict[str, ProviderConfig]:
    """Deserialize providers from settings.json, falling back to defaults."""
    provider_dicts = persisted.get("providers", {})
    result: Dict[str, ProviderConfig] = {}
    for ptype in ProviderType:
        key = ptype.value
        if key in provider_dicts:
            result[key] = ProviderConfig.from_dict(provider_dicts[key])
        else:
            result[key] = PROVIDER_DEFAULTS[ptype]
    return result


def providers_to_persisted(providers: Dict[str, ProviderConfig]) -> dict:
    """Serialize providers dict for settings.json storage."""
    return {k: v.to_dict() for k, v in providers.items()}


def get_active_provider_key(providers: Dict[str, ProviderConfig], model: str) -> str:
    """Return the api_key for the provider that owns *model*."""
    ptype = _provider_for_model(model)
    if ptype and ptype.value in providers:
        cfg = providers[ptype.value]
        if cfg.enabled and cfg.api_key:
            return cfg.api_key
    return ""


def get_active_api_base(providers: Dict[str, ProviderConfig], model: str) -> str:
    """Return the api_base for the provider that owns *model*."""
    ptype = _provider_for_model(model)
    if ptype and ptype.value in providers:
        cfg = providers[ptype.value]
        if cfg.enabled and cfg.api_base:
            return cfg.api_base
    return ""
