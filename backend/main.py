"""
FastAPI application entry-point.

Start with::

    cd backend
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload
"""

# Prevent LiteLLM from doing a blocking network fetch for the model cost map
# at import time (can hang for 30s+ without internet). Must run before any
# litellm import.
import os as _os
_os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes.settings import router as settings_router, load_persisted_settings
from api.routes.targets import router as targets_router
from api.routes.tasks import router as tasks_router
from api.routes.users import router as users_router, bootstrap_rbac
from api.routes.warroom import router as warroom_router
from api.websocket import router as ws_router
from core.config import settings
from core.logger import log
from core.redis_client import init_redis, close_redis
from db.init_db import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialise tracing (no-op when OTLP_ENDPOINT is unset)
    from core.tracing import init_tracing, shutdown_tracing
    init_tracing()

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

    # RBAC bootstrap (creates default tenant + admin if RBAC enabled)
    try:
        await bootstrap_rbac()
    except Exception as exc:
        log.warning(f"[rbac] bootstrap skipped: {exc}")

    # Initialise Redis connection pool
    try:
        await init_redis()
    except Exception as exc:
        log.warning(f"[redis] init skipped — Redis may not be available: {exc}")

    # Pre-initialise CVE enricher (NVD 2.0 data) in background
    try:
        from plugins.cve_enricher import get_cve_enricher
        enricher = get_cve_enricher()
        import asyncio as _asyncio
        _asyncio.create_task(enricher.initialize(api_key=settings.NVD_API_KEY))
    except Exception as exc:
        log.warning(f"[cve] background init skipped: {exc}")

    yield

    # ── Graceful shutdown ──────────────────────────────────────────────
    log.info("Shutting down — cancelling running tasks …")

    from api.routes.tasks import _running_tasks
    if _running_tasks:
        log.info(f"Cancelling {len(_running_tasks)} running task(s) …")
        for tid, t in list(_running_tasks.items()):
            t.cancel()
        # Wait up to 30s for tasks to wind down
        try:
            import asyncio as _asyncio
            await _asyncio.wait_for(
                _asyncio.gather(*_running_tasks.values(), return_exceptions=True),
                timeout=30,
            )
        except _asyncio.TimeoutError:
            log.warning("Some tasks did not finish within 30s grace period")
        # Mark remaining as cancelled in DB
        try:
            from datetime import datetime, timezone
            session = await new_session()
            try:
                for tid in _running_tasks:
                    from db.models import Task as _Task
                    from sqlmodel import select as _select
                    result = await session.exec(_select(_Task).where(_Task.id == tid))
                    task = result.one_or_none()
                    if task and task.status == "running":
                        task.status = "cancelled"
                        task.updated_at = datetime.now(timezone.utc)
                        session.add(task)
                await session.commit()
            finally:
                await session.close()
        except Exception as exc:
            log.warning(f"Failed to mark tasks as cancelled during shutdown: {exc}")

    # Release Redis pool
    try:
        await close_redis()
    except Exception as exc:
        log.warning(f"[redis] close error: {exc}")

    await shutdown_tracing()

    log.info(f"{settings.APP_NAME} shutting down …")


app = FastAPI(
    title=settings.APP_NAME,
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── Request ID + body size guard ───────────────────────────────────────────

from uuid import uuid4 as _uuid4
from fastapi import Request as _Request
from starlette.responses import JSONResponse as _JSONResponse

MAX_BODY_SIZE = 10 * 1024 * 1024  # 10 MB


@app.middleware("http")
async def request_guard_middleware(request: _Request, call_next):
    # X-Request-ID propagation
    request_id = request.headers.get("X-Request-ID", _uuid4().hex[:12])
    request.state.request_id = request_id

    # Body size check (read+reject before downstream processing)
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_BODY_SIZE:
        return _JSONResponse(
            status_code=413,
            content={"detail": f"Request body too large. Max {MAX_BODY_SIZE // 1024 // 1024} MB."},
            headers={"X-Request-ID": request_id},
        )

    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response

# ── Rate limiter (before CORS — applies to all origins) ────────────────────

from core.rate_limiter import RateLimitMiddleware
app.add_middleware(RateLimitMiddleware)

# ── CORS (permissive by default — tighten in production) ───────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── routers ─────────────────────────────────────────────────────────────────

app.include_router(settings_router)
app.include_router(targets_router)
app.include_router(tasks_router)
app.include_router(users_router)
app.include_router(warroom_router)
app.include_router(ws_router)


# ── Prometheus metrics ──────────────────────────────────────────────────────


@app.get("/metrics")
async def metrics():
    from fastapi.responses import PlainTextResponse
    from core.metrics import get_metrics
    return PlainTextResponse(content=get_metrics(), media_type="text/plain; version=0.0.4")


# ── health check ────────────────────────────────────────────────────────────


@app.get("/health")
async def health() -> dict:
    status = {"status": "ok", "app": settings.APP_NAME, "database": "ok", "redis": "ok"}

    # Check database connectivity
    try:
        from db.session import new_session
        session = await new_session()
        try:
            from sqlalchemy import text
            await session.exec(text("SELECT 1"))
        finally:
            await session.close()
    except Exception as exc:
        status["database"] = "error"
        status["status"] = "degraded"
        status["database_error"] = str(exc)[:200]

    # Check redis connectivity
    try:
        from core.redis_client import _redis
        if _redis is not None:
            await _redis.ping()
        else:
            status["redis"] = "not_initialized"
            status["status"] = "degraded"
    except Exception as exc:
        status["redis"] = "error"
        status["status"] = "degraded"
        status["redis_error"] = str(exc)[:200]

    return status
