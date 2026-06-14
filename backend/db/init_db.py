"""
Database initialisation — creates all tables on application startup.
"""

from loguru import logger
from sqlmodel import SQLModel

from db.session import get_engine


async def init_db() -> None:
    """
    Create all tables defined in SQLModel metadata.

    Called during FastAPI ``lifespan`` startup.
    Safe to call multiple times — ``create_all`` uses ``IF NOT EXISTS``.
    """
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)

    logger.success("[db] all tables created / verified")
