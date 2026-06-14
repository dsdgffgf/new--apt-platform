"""
FastAPI application entry-point.

Start with::

    cd backend
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes.settings import router as settings_router, load_persisted_settings
from api.routes.targets import router as targets_router
from api.routes.tasks import router as tasks_router
from api.routes.warroom import router as warroom_router
from api.websocket import router as ws_router
from core.config import settings
from core.logger import log
from core.redis_client import init_redis, close_redis
from db.init_db import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info(f"{settings.APP_NAME} v0.1.0 starting …")

    tokens = settings.auth_tokens
    if settings.BYPASS_AUTH:
        log.warning("BYPASS_AUTH is ON — all bearer-token checks are skipped! (testing only)")
    elif not tokens:
        log.warning(
            "AUTH_WHITELIST is empty — no API tokens configured. "
            "Set AUTH_WHITELIST=sk-xxx in .env to allow access."
        )

    # Apply persisted settings (from dashboard) on top of .env
    try:
        persisted = load_persisted_settings()
        if persisted.get("llm_api_key"):
            settings.LLM_API_KEY = persisted["llm_api_key"]
        if persisted.get("deepseek_pro_model"):
            settings.DEEPSEEK_PRO_MODEL = persisted["deepseek_pro_model"]
        if persisted.get("deepseek_flash_model"):
            settings.DEEPSEEK_FLASH_MODEL = persisted["deepseek_flash_model"]
        if persisted.get("auth_whitelist"):
            settings.AUTH_WHITELIST = persisted["auth_whitelist"]
        log.success("[config] persisted settings loaded from settings.json")
    except Exception as exc:
        log.warning(f"[config] no persisted settings: {exc}")

    # Create database tables on startup
    try:
        await init_db()
        log.success("[db] database initialised")
    except Exception as exc:
        log.warning(f"[db] init skipped — database may not be available: {exc}")

    # Initialise Redis connection pool
    try:
        await init_redis()
    except Exception as exc:
        log.warning(f"[redis] init skipped — Redis may not be available: {exc}")

    yield

    # Release Redis pool
    try:
        await close_redis()
    except Exception as exc:
        log.warning(f"[redis] close error: {exc}")

    log.info(f"{settings.APP_NAME} shutting down …")


app = FastAPI(
    title=settings.APP_NAME,
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── CORS (permissive by default — tighten in production) ───────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── routers ─────────────────────────────────────────────────────────────────

app.include_router(settings_router)
app.include_router(targets_router)
app.include_router(tasks_router)
app.include_router(warroom_router)
app.include_router(ws_router)


# ── health check ────────────────────────────────────────────────────────────


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "app": settings.APP_NAME}
