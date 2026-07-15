"""
Database initialisation — runs Alembic migrations on application startup.
"""

from pathlib import Path

from alembic import command
from alembic.config import Config
from loguru import logger


async def init_db() -> None:
    """
    Run all pending Alembic migrations.

    Called during FastAPI ``lifespan`` startup.
    The alembic.ini at the backend root plus migrations/env.py are
    configured to read the database URL from the application config.
    """
    alembic_ini = Path(__file__).resolve().parent.parent / "alembic.ini"
    if not alembic_ini.exists():
        logger.warning("[db] alembic.ini not found — skipping migrations")
        return

    cfg = Config(str(alembic_ini))
    # Prevent alembic from reading its own sqlalchemy.url; env.py sets it
    cfg.set_main_option("sqlalchemy.url", "")
    command.upgrade(cfg, "head")

    logger.success("[db] migrations applied (head)")
