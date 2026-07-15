import sys

from loguru import logger

from core.config import settings


def _parse_per_module_levels(config: str) -> dict[str, str]:
    """Parse ``module=LEVEL,module=LEVEL`` into {module_prefix: level_name}."""
    result: dict[str, str] = {}
    if not config:
        return result
    for pair in config.split(","):
        pair = pair.strip()
        if "=" in pair:
            mod, lvl = pair.split("=", 1)
            result[mod.strip()] = lvl.strip().upper()
    return result


def _make_stdout_filter(per_module: dict[str, str], default_level: str):
    """Build a filter function that applies per-module log-level overrides."""
    # Pre-resolve level numbers so we don't look them up per-record
    default_no = logger.level(default_level).no
    module_levels = [
        (prefix, logger.level(lvl).no)
        for prefix, lvl in per_module.items()
    ]

    def _filter(record: dict) -> bool:
        record_module = record["name"]
        for prefix, level_no in module_levels:
            if record_module.startswith(prefix):
                return record["level"].no >= level_no
        return record["level"].no >= default_no

    return _filter


def setup_logger():
    """Configure loguru with async (enqueued) handlers and daily rotation."""
    logger.remove()

    per_module = _parse_per_module_levels(settings.LOG_LEVEL_PER_MODULE)

    # ── stdout (structured, colourised, per-module level support) ─────
    stdout_filter = _make_stdout_filter(per_module, settings.LOG_LEVEL)

    logger.add(
        sys.stdout,
        level=0,  # let filter decide
        filter=stdout_filter,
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

    if per_module:
        logger.debug(f"Per-module log levels: {per_module}")

    return logger


log = setup_logger()
