"""
System status route - powers the "Connected to NVD API | Database last
synced ... | N CVEs cached" status bar on the Query Input Screen (report
section 3.7, Figure 10).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import get_db
from app.schemas.vulnerability import SystemStatus
from app.services.ai_engine import get_ai_engine
from app.services.cache import CacheService
from app.services.data_service import DataService
from app.services.nvd_client import NvdClient

router = APIRouter(prefix="/system", tags=["System"])
settings = get_settings()


@router.get("/status", response_model=SystemStatus)
async def system_status(db: AsyncSession = Depends(get_db)):
    data_service = DataService(db)
    nvd = NvdClient()
    cache = CacheService()

    nvd_reachable = await nvd.check_reachable()
    cached_count = await data_service.cached_cve_count()
    last_sync = await data_service.most_recent_sync()
    redis_ok = await cache.ping()

    return SystemStatus(
        nvd_api_reachable=nvd_reachable,
        nvd_api_base_url=settings.NVD_API_BASE_URL,
        database_last_sync=last_sync,
        cached_cve_count=cached_count,
        ai_provider=settings.AI_PROVIDER,
        ai_model=get_ai_engine().model,
        cache_backend="redis (connected)" if redis_ok else "redis (unreachable)",
    )


@router.get("/health")
async def health():
    return {"status": "ok"}
