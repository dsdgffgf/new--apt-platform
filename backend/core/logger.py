import sys

from loguru import logger

from core.config import settings


def setup_logger():
    """Configure loguru with async (enqueued) handlers and daily rotation."""
    logger.remove()

    # ── stdout (structured, colourised) ────────────────────────────────
    logger.add(
        sys.stdout,
        level=settings.LOG_LEVEL,
        format=(
            "<green>{time:YYYY-MM-DD HH:mm:ss.SSS}</green> | "
            "<level>{level: <8}</level> | "
            "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - "
            "<level>{message}</level>"
        ),
        enqueue=True,
        colorize=True,
        backtrace=True,
        diagnose=settings.DEBUG,
    )

    # ── file (daily rotation, 30-day retention, gzip) ─────────────────
    logger.add(
        "logs/pentest_{time:YYYY-MM-DD}.log",
        rotation="00:00",
        retention="30 days",
        level="DEBUG",
        format=(
            "{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | "
            "{name}:{function}:{line} | {message}"
        ),
        enqueue=True,
        encoding="utf-8",
        compression="gz",
        backtrace=True,
        diagnose=True,
    )

    return logger


log = setup_logger()
