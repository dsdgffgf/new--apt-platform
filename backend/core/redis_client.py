"""
Async Redis client — connection pool, lifespan hooks, and Pub/Sub helpers.

Provides a module-level ``Redis`` instance initialised during FastAPI lifespan.
All WebSocket broadcasting and cross-process messaging goes through Redis Pub/Sub.
"""

from __future__ import annotations

import json
from typing import Any, Optional

import redis.asyncio as aioredis
from loguru import logger

from core.config import settings

# ── Module-level globals ──────────────────────────────────────────────────────

_redis: Optional[aioredis.Redis] = None


async def init_redis() -> None:
    """Create the async Redis connection pool. Called once at app startup."""
    global _redis
    url = settings.redis_url
    logger.info(f"[redis] connecting to {settings.REDIS_HOST}:{settings.REDIS_PORT} …")
    _redis = aioredis.from_url(
        url,
        encoding="utf-8",
        decode_responses=True,
        max_connections=50,
        protocol=2,  # RESP2 for Redis < 6.0 compatibility
    )
    # Smoke-test the connection
    await _redis.ping()
    logger.success(f"[redis] connected (db={settings.REDIS_DB})")


async def close_redis() -> None:
    """Close the Redis connection pool. Called once at app shutdown."""
    global _redis
    if _redis is not None:
        await _redis.aclose()
        _redis = None
        logger.info("[redis] connection pool closed")


async def get_redis() -> Optional[aioredis.Redis]:
    """Return the global async Redis client (or ``None`` if not initialised)."""
    return _redis


# ── Pub/Sub helpers ───────────────────────────────────────────────────────────


async def publish_event(channel: str, message: dict[str, Any]) -> int:
    """
    Publish a JSON-serialised message to *channel* via Redis Pub/Sub.

    Returns the number of subscribers that received the message (0 if none).
    This is non-blocking and fire-and-forget — callers don't need to await
    the result unless they need the subscriber count.
    """
    if _redis is None:
        logger.warning("[redis] publish skipped — client not initialised")
        return 0
    payload = json.dumps(message, ensure_ascii=False, default=str)
    return await _redis.publish(channel, payload)
