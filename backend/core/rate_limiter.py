"""
Sliding-window rate limiter — 60 requests per minute per IP.

Uses Redis for distributed rate limiting with an in-memory fallback
for development / single-worker scenarios.
"""

import time
from collections import defaultdict
from typing import Optional

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

EXEMPT_PATHS = {"/health", "/metrics", "/docs", "/redoc", "/openapi.json"}
RATE_LIMIT = 60       # requests
RATE_WINDOW = 60      # seconds


class _InMemoryStore:
    """Per-IP sliding window counter (fallback when Redis is unavailable)."""

    def __init__(self):
        self._windows: dict[str, list[float]] = defaultdict(list)

    def _prune(self, key: str, now: float) -> None:
        cutoff = now - RATE_WINDOW
        self._windows[key] = [t for t in self._windows[key] if t > cutoff]
        if not self._windows[key]:
            del self._windows[key]

    def check(self, key: str) -> bool:
        """Return True if within limit, False if exceeded."""
        now = time.monotonic()
        self._prune(key, now)
        if len(self._windows[key]) >= RATE_LIMIT:
            return False
        self._windows[key].append(now)
        return True


_inmem = _InMemoryStore()


async def _redis_check(key: str) -> Optional[bool]:
    """Check rate limit via Redis sorted-set sliding window. Returns None if Redis is down."""
    try:
        from core.redis_client import _redis
        if _redis is None:
            return None
        now = time.time()
        window_start = now - RATE_WINDOW
        pipe = _redis.pipeline()
        pipe.zremrangebyscore(key, 0, window_start)
        pipe.zcard(key)
        pipe.zadd(key, {str(now): now})
        pipe.expire(key, RATE_WINDOW + 10)
        _, count, _, _ = await pipe.execute()
        return count < RATE_LIMIT
    except Exception:
        return None


async def check_rate_limit(ip: str) -> bool:
    """Return True if request is within rate limit."""
    result = await _redis_check(f"ratelimit:{ip}")
    if result is not None:
        return result
    return _inmem.check(ip)


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path in EXEMPT_PATHS:
            return await call_next(request)

        ip = request.client.host if request.client else "unknown"
        allowed = await check_rate_limit(ip)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Try again in 60 seconds."},
                headers={"Retry-After": "60"},
            )
        return await call_next(request)
