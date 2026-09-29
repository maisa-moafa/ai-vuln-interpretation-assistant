"""
FR-10: Database Sync - "Refresh local CVE cache from NVD API on a
configurable schedule (default: daily)."

Implemented with APScheduler running in-process alongside the FastAPI app.
"""
from __future__ import annotations

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.db.session import AsyncSessionLocal
from app.services.data_service import DataService
from app.services.nvd_client import NvdApiError, NvdClient, normalize_cve_record

logger = get_logger(__name__)
settings = get_settings()

_scheduler: AsyncIOScheduler | None = None


async def run_daily_sync() -> int:
    logger.info("nvd_scheduled_sync_started")
    nvd = NvdClient()
    refreshed = 0
    try:
        recent = await nvd.get_recently_modified(hours=24, results_per_page=500)
    except NvdApiError as exc:
        logger.error("nvd_scheduled_sync_failed", error=str(exc))
        return 0

    async with AsyncSessionLocal() as db:
        data_service = DataService(db)
        for raw_cve in recent:
            normalized = normalize_cve_record(raw_cve)
            await data_service._upsert_cache_row(normalized)  # noqa: SLF001
            refreshed += 1

    logger.info("nvd_scheduled_sync_completed", refreshed=refreshed)
    return refreshed


def start_scheduler() -> AsyncIOScheduler | None:
    global _scheduler
    if not settings.NVD_SYNC_ENABLED:
        logger.info("nvd_scheduled_sync_disabled")
        return None

    _scheduler = AsyncIOScheduler(timezone="UTC")
    _scheduler.add_job(
        run_daily_sync,
        trigger="cron",
        hour=settings.NVD_SYNC_CRON_HOUR,
        minute=0,
        id="nvd_daily_sync",
        replace_existing=True,
    )
    _scheduler.start()
    logger.info("nvd_scheduler_started", hour=settings.NVD_SYNC_CRON_HOUR)
    return _scheduler


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        _scheduler.shutdown(wait=False)
        _scheduler = None
