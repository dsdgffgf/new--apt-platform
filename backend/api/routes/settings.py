"""
Settings endpoints — LLM config, auth whitelist, latency testing.

PUT   /api/v1/settings/llm           — save LLM + auth configuration
GET   /api/v1/settings/llm           — read current configuration
POST  /api/v1/settings/test-latency  — probe a model's round-trip latency
"""

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from loguru import logger
from pydantic import BaseModel, Field

from core.config import settings
from core.llm_router import LLMError, TaskType, llm_manager

# ── persistence ─────────────────────────────────────────────────────────────

SETTINGS_FILE = Path("./data/settings.json")


def _ensure_data_dir() -> None:
    SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)


def load_persisted_settings() -> Dict[str, Any]:
    """Load settings from local JSON, returning {} if the file is missing."""
    if not SETTINGS_FILE.exists():
        return {}
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning(f"Failed to load settings.json: {exc}")
        return {}


def save_persisted_settings(data: Dict[str, Any]) -> None:
    """Atomically write settings to the local JSON file."""
    _ensure_data_dir()
    tmp = SETTINGS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(SETTINGS_FILE)


# ═══════════════════════════════════════════════════════════════════════════════
# Models
# ═══════════════════════════════════════════════════════════════════════════════


class LLMSettingsRequest(BaseModel):
    llm_api_key: str = ""
    deepseek_pro_model: str = "deepseek/deepseek-chat"
    deepseek_flash_model: str = "deepseek/deepseek-chat"
    vllm_endpoint: str = ""
    vllm_model_name: str = ""
    auth_whitelist: str = ""
    max_retries: int = Field(default=3, ge=1, le=10)
    retry_min_wait: int = Field(default=2, ge=1, le=30)
    retry_max_wait: int = Field(default=10, ge=2, le=120)
    providers: dict = Field(default_factory=dict)


class LatencyTestRequest(BaseModel):
    model: str = "deepseek/deepseek-chat"
    timeout: int = Field(default=30, ge=5, le=120)


class LatencyTestResponse(BaseModel):
    model: str
    latency_ms: float
    status: str  # "ok" | "error"
    error: Optional[str] = None


class AuthWhitelistRequest(BaseModel):
    tokens: List[str] = Field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════════
# Auth (reuse bearer-token whitelist)
# ═══════════════════════════════════════════════════════════════════════════════

from api.routes.tasks import verify_auth  # noqa: E402

# ═══════════════════════════════════════════════════════════════════════════════
# Routes
# ═══════════════════════════════════════════════════════════════════════════════

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


@router.get("")
async def read_merged_settings(token: str = Depends(verify_auth)) -> dict:
    """Return LLM config + auth whitelist + providers in the shape the frontend expects."""
    persisted = load_persisted_settings()
    raw_whitelist = settings.AUTH_WHITELIST or persisted.get("auth_whitelist", "")
    tokens = [t.strip() for t in raw_whitelist.split(",") if t.strip()] if raw_whitelist else []

    providers = getattr(settings, 'providers', {})
    providers_serialized = {}
    for key, cfg in providers.items():
        d = cfg.to_dict() if hasattr(cfg, 'to_dict') else cfg
        if d.get("api_key"):
            d["api_key"] = _mask(d["api_key"])
        providers_serialized[key] = d

    return {
        "llm": {
            "llm_api_key": _mask(settings.LLM_API_KEY or persisted.get("llm_api_key", "")),
            "deepseek_pro_model": settings.DEEPSEEK_PRO_MODEL or persisted.get("deepseek_pro_model", ""),
            "deepseek_flash_model": settings.DEEPSEEK_FLASH_MODEL or persisted.get("deepseek_flash_model", ""),
            "vllm_endpoint": settings.VLLM_ENDPOINT or persisted.get("vllm_endpoint", ""),
            "vllm_model_name": settings.VLLM_MODEL_NAME or persisted.get("vllm_model_name", ""),
        },
        "auth_whitelist": tokens,
        "providers": providers_serialized,
    }


@router.put("/auth-whitelist")
async def save_auth_whitelist(
    payload: AuthWhitelistRequest,
    token: str = Depends(verify_auth),
) -> dict:
    """Save only the auth whitelist tokens (comma-separated)."""
    raw = ",".join(payload.tokens) if payload.tokens else ""
    settings.AUTH_WHITELIST = raw

    # Merge into persisted settings
    persisted = load_persisted_settings()
    persisted["auth_whitelist"] = raw
    save_persisted_settings(persisted)

    logger.info(f"[settings] auth whitelist updated ({len(tokens)} tokens)")
    return {"status": "saved", "token_count": len(tokens)}


@router.put("/llm")
async def save_llm_settings(
    payload: LLMSettingsRequest,
    token: str = Depends(verify_auth),
) -> dict:
    """
    Persist LLM routing configuration, providers, and auth whitelist.

    Settings are saved to ``./data/settings.json`` and applied to the
    running process (config singleton + LLM manager) immediately.
    """
    data = payload.model_dump()
    # Preserve existing providers if the frontend didn't send any
    if not payload.providers:
        existing_merged = load_persisted_settings()
        if existing_merged.get("providers"):
            data["providers"] = existing_merged["providers"]
    save_persisted_settings(data)

    # Apply to runtime config
    if payload.llm_api_key:
        settings.LLM_API_KEY = payload.llm_api_key
    if payload.deepseek_pro_model:
        settings.DEEPSEEK_PRO_MODEL = payload.deepseek_pro_model
    if payload.deepseek_flash_model:
        settings.DEEPSEEK_FLASH_MODEL = payload.deepseek_flash_model
    if payload.vllm_endpoint is not None:
        settings.VLLM_ENDPOINT = payload.vllm_endpoint or None
    if payload.vllm_model_name is not None:
        settings.VLLM_MODEL_NAME = payload.vllm_model_name or None
    if payload.auth_whitelist is not None:
        settings.AUTH_WHITELIST = payload.auth_whitelist

    # Apply provider configs
    if payload.providers:
        from core.model_providers import ProviderConfig
        providers = {}
        for key, cfg_data in payload.providers.items():
            providers[key] = ProviderConfig(**cfg_data)
        settings.__dict__["_providers"] = providers
        # Re-init litellm api_key from the first enabled provider
        for cfg in providers.values():
            if cfg.enabled and cfg.api_key:
                import litellm
                litellm.api_key = cfg.api_key
                break

    logger.info("[settings] LLM configuration saved and applied")
    return {"status": "saved", "file": str(SETTINGS_FILE.resolve())}


@router.get("/llm")
async def read_llm_settings(token: str = Depends(verify_auth)) -> dict:
    """
    Return the current LLM + auth configuration.

    Merges persisted settings on top of the runtime ``Settings`` singleton
    so the response reflects what was last explicitly saved.
    """
    persisted = load_persisted_settings()
    providers = getattr(settings, 'providers', {})
    providers_serialized = {}
    for key, cfg in providers.items():
        d = cfg.to_dict() if hasattr(cfg, 'to_dict') else cfg
        if d.get("api_key"):
            d["api_key"] = _mask(d["api_key"])
        providers_serialized[key] = d

    return {
        "llm_api_key": _mask(settings.LLM_API_KEY or persisted.get("llm_api_key", "")),
        "deepseek_pro_model": settings.DEEPSEEK_PRO_MODEL or persisted.get("deepseek_pro_model", ""),
        "deepseek_flash_model": settings.DEEPSEEK_FLASH_MODEL or persisted.get("deepseek_flash_model", ""),
        "vllm_endpoint": settings.VLLM_ENDPOINT or persisted.get("vllm_endpoint", ""),
        "vllm_model_name": settings.VLLM_MODEL_NAME or persisted.get("vllm_model_name", ""),
        "auth_whitelist": _mask_tokens(settings.AUTH_WHITELIST or persisted.get("auth_whitelist", "")),
        "max_retries": persisted.get("max_retries", 3),
        "retry_min_wait": persisted.get("retry_min_wait", 2),
        "retry_max_wait": persisted.get("retry_max_wait", 10),
        "providers": providers_serialized,
    }


@router.post("/test-latency", response_model=LatencyTestResponse)
async def test_latency(
    payload: LatencyTestRequest,
    token: str = Depends(verify_auth),
) -> LatencyTestResponse:
    """
    Send a minimal ping prompt to the specified model and measure round-trip
    latency (wall-clock milliseconds).
    """
    t0 = time.perf_counter()
    try:
        await llm_manager.chat(
            [{"role": "user", "content": "ping"}],
            task_type=TaskType.LOG_ANALYSIS,
            temperature=0.0,
            max_tokens=16,
            timeout=payload.timeout,
        )
        latency_ms = (time.perf_counter() - t0) * 1000
        logger.info(f"[settings] latency test: {payload.model} → {latency_ms:.0f}ms")
        return LatencyTestResponse(
            model=payload.model,
            latency_ms=round(latency_ms, 1),
            status="ok",
        )
    except LLMError as exc:
        latency_ms = (time.perf_counter() - t0) * 1000
        return LatencyTestResponse(
            model=payload.model,
            latency_ms=round(latency_ms, 1),
            status="error",
            error=str(exc),
        )
    except Exception as exc:
        latency_ms = (time.perf_counter() - t0) * 1000
        logger.warning(f"[settings] latency test failed: {payload.model} — {exc}")
        return LatencyTestResponse(
            model=payload.model,
            latency_ms=round(latency_ms, 1),
            status="error",
            error=str(exc),
        )


# ── helpers ─────────────────────────────────────────────────────────────────


def _mask(value: str, visible: int = 8) -> str:
    if not value:
        return ""
    if len(value) <= visible:
        return value
    return value[:visible] + "*" * (len(value) - visible)


def _mask_tokens(value: str) -> str:
    if not value:
        return ""
    tokens = value.split(",")
    masked = []
    for t in tokens:
        t = t.strip()
        if len(t) <= 8:
            masked.append(t)
        else:
            masked.append(t[:4] + "*" * (len(t) - 8) + t[-4:])
    return ", ".join(masked)
