"""
Async SQLModel session factory and FastAPI dependency.

Usage in routes::

    from db.session import get_session
    from sqlmodel.ext.asyncio.session import AsyncSession

    @router.get("/items")
    async def list_items(session: AsyncSession = Depends(get_session)):
        ...
"""

from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import create_async_engine
from sqlmodel.ext.asyncio.session import AsyncSession
from loguru import logger

from core.config import settings

# ── engine ──────────────────────────────────────────────────────────────────

_engine = None


def get_engine():
    """Return (or create) the async SQLAlchemy engine."""
    global _engine
    if _engine is None:
        url = settings.database_url
        logger.info(f"[db] connecting to {url.split('@')[-1] if '@' in url else url}")
        is_sqlite = "sqlite" in url
        kwargs: dict = dict(echo=settings.DEBUG)
        if not is_sqlite:
            kwargs.update(pool_size=5, max_overflow=10, pool_pre_ping=True,
                          connect_args={"timeout": 5})
        _engine = create_async_engine(url, **kwargs)
    return _engine


# ── session factory ─────────────────────────────────────────────────────────

_async_session_factory = None


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency: yields an async session and closes it after the request."""
    global _async_session_factory
    if _async_session_factory is None:
        from sqlmodel.ext.asyncio.session import AsyncSession as _AsyncSession  # noqa: F811
        engine = get_engine()
        from sqlalchemy.ext.asyncio import async_sessionmaker
        _async_session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with _async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def new_session() -> AsyncSession:
    """Create a standalone session (for background tasks outside request scope)."""
    global _async_session_factory
    if _async_session_factory is None:
        from sqlalchemy.ext.asyncio import async_sessionmaker
        engine = get_engine()
        _async_session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return _async_session_factory()
